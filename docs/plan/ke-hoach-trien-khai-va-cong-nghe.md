# Kế hoạch triển khai và lựa chọn công nghệ — DuetVault: Két riêng tư & Space chia sẻ

**Phiên bản:** 1.20 — 24/12/2026 (đồng bộ trạng thái code mốc `f26a96f` đã push; VPS Oracle là máy ARM Ampere A1)\
**Dựa trên:** `spec-ung-dung-ket-anh-video.md` bản 1.21  
**Trạng thái:** Tên công khai **DuetVault**; DuoVault là codename nội bộ/tên repo hiện tại, không đổi tên repo/package trong đợt này; mockup đã đồng bộ tên DuetVault/spec 1.20 (20/12/2026), 54 màn, giá placeholder “Chưa công bố giá” (O11/O12 chưa chốt), chưa tra cứu thương hiệu chính thức, không tick gate nào. **Trạng thái 24/12/2026:** Mốc code `f26a96f` đã push (trước commit đồng bộ docs này), AC 25/24/20/0; PG17 thật Dot áp `0000–0024`, ledger 24 (PR #19 fixture merge `4c7c2a5`); schema `0025–0032` đã push nhưng CHƯA proven trên PG17 thật, chờ Dot chạy lại + cross-review, finding Dot chưa đóng. Finding Dot đã sửa phía code/checker, chưa đóng tới khi Dot chạy lại PG17 thật + cross-review: preflight `0025–0027` derivation (`99beda7`+`50ab084`, bổ sung conkey first-reference + simple CASE searched theo quan sát PG17 thật `c170fc2` — sửa theo quan sát không phải đã áp/proven), BLOCK `0024` COMMIT genesis→slice `0029`, account-lock validator→`0030`, fixture publication admin disposable (`afb125d`/`489836b`), legacy pending provenance domain `45af141` (không slice SQL), recovery-revoke→`0031`, trục thao tác cuối + begin đầu tiên→`0032` (`567844a`…`f9c4d69`, checker 6427/2642 đo lại 24/12/2026). Schema `0020–0032` append-after-grants, registry 36 mã công khai. Adapter/endpoint fake/in-memory: grant/evidence/token bind phiên presenter fail-closed generic (`cfd1521`, `02a9c63`, `aa10d9e`, `e0b6b80`, `155bbe4`), endpoint chuyển két mười một thao tác đơn presenter một `public_code` generic (`970eef8`…`c4ce8a7`, effectuate `c33a2f4`/`814a942`) + một composite presenter generic (`de5dede`/`f26a96f`): `effectuate_promotion` chỉ presenter máy đích phiên sống trong critical section, binding suy từ scope, chữ ký không tham số binding/`Option`/policy, token tiêu hao cùng transaction promote/complete, cấm giữ token qua request, exact-retry `AlreadyApplied` không token; đường effectuate sessionless cho scheduler cố ý không tồn tại theo thiết kế (dummy binding = brick lần chuyển; scheduler chỉ observe/expire + fail/invalidate/cleanup), residual cũ đóng bằng quyết định thiết kế, không phải việc còn thiếu, không tuyên bố đã hỗ trợ sessionless; composite fake `effectuate_promote_complete` một-lần-gọi presenter máy đích, staged transfer + prepared promote, một commit point, lỗi generic `vault.transfer_not_available`, abort giữ nguyên hai aggregate + ba operation id không cháy, exact-retry không ack partial, không heal, outcome không token/`AlreadyApplied`, sổ grant nguyên tử thêm trục phiên presenter + nối revoke/enroll phê duyệt hai pha mô phỏng CAS (`b373971`, `053e796`, `6c1e8d6`; không phải transaction DB), kho dev bind phiên bảy thao tác (`59dd569`) hợp nhất một `SessionLedger` dùng chung bundle+kho dev (`52080ec`; chỉ chung khi inject cùng handle, register qua kho dev không kiểm `Revoked`), facade login fake qua bundle kiểm `Revoked`, register một sổ rồi mới mint scope (`ed4bc6a`; không tự xác thực, chưa policy TTL phiên), logout presenter bind bộ ba generic/idempotent (`96e450d`), rate-limit phát hành OTP fake ba trục email/thiết bị/IP nối issuance, exact-retry bypass limiter, generic `otp.not_available` (`4f26a78`…`542f2c6`; chưa mail/mã/HMAC/lookup, chạm trần không phải lockout), retention sổ phiên prune bản ghi hết hạn kèm register chống brick fail-closed (`e3aaf46`…`1b162e8`; chỉ prune kèm register, tombstone chưa hết hạn vẫn chiếm trần tới `expires_at`, đồng hồ lùi có thể hồi sinh bản ghi chưa prune, chưa hết brick tuyệt đối, chưa policy TTL phiên thật), facade genesis fake hai store prepare/commit chỉ `plan_account_creation` mint phía app (`c2fad5c`, `bb06282`), sealed wrapper ledger-from-plan bind account+operation (`088482e`), exact-retry genesis ack receipt bind ceremony hai phía generic (`7fb4605`, `8896a7d`), bundle bind operation genesis không ack transplant khác operation (`2254616`; nguyên tử chỉ ở hai store, caller drop outcome là genesis nửa vời, không duy nhất toàn cục email/thiết bị/operation, transplant cùng operation khác intent còn residual, khẳng định ceremony/OTP/vault là kỷ luật call-site), rate-limit genesis fake hai trục thiết bị/IP (≤5/≤20 mỗi giờ, cửa sổ trượt nửa mở `(now − 3_600, now]`, không trục email/toàn cục tránh khóa-nạn-nhân/tự DoS) đứng trước facade, admission đầu tiên, tiêu hao không hoàn/không reset khi thành công, exact-retry bypass limiter, generic `account.creation_not_available` (`0ab6dc4`; chạm trần không phải lockout), component rate-limit login attempt fake hai trục thiết bị/IP (≤20/≤60 mỗi giờ, không trục email/tài khoản tránh khóa-nạn-nhân/oracle liệt kê, không đếm OTP/khóa khôi phục, generic `auth.not_available`, không hoàn/không reset/không bypass) CHƯA nối dây — không consumer ngoài export `lib.rs`, không nối facade login (chạm trần không phải lockout), BLOCK expose HTTP genesis/login vẫn nguyên tới khi có xác thực thật + persistence/đa tiến trình/suy digest-proxy/chống lạm dụng tầng HTTP, grandfather fail-closed không API backfill (`fd2893c`/`8830056`: exact-retry không ack, slot pending không chữa đầu sổ cũ; residual grandfather CÒN MỞ tới G1, quần thể >0 là quyết định Smith + slice provenance riêng, không tuyên bố quần thể thật = 0), preflight G1 grandfather (`875ad97`..`f67c27d`: `GRANDFATHER_PREFLIGHT_COUNT_SQL` read-only một SELECT hai count + evaluator fail-closed chỉ (0,0) qua + hợp đồng executor; CHƯA chạy PG17 thật/quần thể thật, chưa executor thật, residual còn mở, preflight = 0 không chứng minh mọi đầu sổ load được), endpoint hệ thống sessionless fake/in-memory bốn thao tác chuyển két (`bb5126f`/`313ffce` confirm relay cleanup hai khẳng định tươi riêng; `0f8f01c`/`bd88e66` observe/fail/invalidate assertion worker riêng không hoán đổi compile-time; actor snapshot đúng `None`, cửa sổ 900s, sàn `observed_at >= last_event_at`, generic `vault.transfer_not_available`, exact-retry cần assertion tươi; không phải auth worker thật, không suy ra HTTP/router) — BLOCK sub-scope worker còn lại chưa đóng (auth worker/scheduler thật G1, xác minh xoá relay vật lý thật), effectuate sessionless không còn là mục chờ mở (đóng bằng quyết định thiết kế ở trên), mint assertion là kỷ luật call-site, caller gọi thẳng domain vẫn qua, fail cause là khai báo worker không phải bằng chứng độc lập, invalidate dựa snapshot server-asserted, CAS/audit/outbox là nghĩa vụ caller, NoChange/AlreadyApplied nội bộ cấm expose HTTP, timing/rate-limit worker chưa xử lý, workspace 3.160 test. Composite thật G1 chưa có (PostgreSQL CAS hai hàng/audit/outbox/operation ledger/ack mất-response chưa có; fake chỉ là atomicity một tiến trình dưới Mutex); presenter nguồn + actor `None` chưa expose, còn BLOCK chờ quyết định riêng; endpoint đơn/token giữ qua request chưa bị type chặn (caller vẫn gọi thẳng domain/endpoint đơn được, kỷ luật transaction), composite là đường wiring mới, thu hẹp/gỡ endpoint đơn là follow-up; exact-retry không ack hai tầng (đơn trả `AlreadyApplied` không token, composite không ack/heal partial); effects đúng một lần + mint scope là kỷ luật call-site, snapshot server-asserted, panic/OOM + mutex poison fail-closed, không crash-atomicity, timing side-channel chưa xử lý, tripwire `compile_fail` chỉ chặn đúng tên `effectuate_promotion` arity 3–6; không suy ra HTTP/router/DB thật. Toàn bộ fake/in-memory một tiến trình/Mutex, mất khi restart: app chưa nối DB, chưa HTTP/DTO/credential/token/cookie thật, executor production chưa có, crypto chưa khóa, G0 chưa ký, không tick gate. PR #17 đã merge (`6f96c50`; chỉ ghi nhận đã merge, không suy ra CI xanh/kết quả thiết bị); Dependabot #8 đang HOLD và #18 (Gradle) chưa có verdict; fix P0 Docker/P1 `dev.sh`/planner/closure-audit purge/CI PG17 đã vào main, chờ Dot cross-review; residual G1/G2 còn nguyên. Kỹ thuật/chính sách sản phẩm do Ember CTO duyệt/ghi nhận; chi tiền/pháp lý/phát hành cho người dùng thật thuộc Smith. Mọi mốc thời gian là **ước lượng thô** để lập kế hoạch nguồn lực, không phải cam kết phát hành (spec §1, R10). Các lựa chọn công nghệ đánh dấu *[Chốt ở G1]* hoặc *[Chốt ở G2]* chỉ được khóa sau khi spike/thẩm định chứng minh; số chuẩn lấy spec §14.2 và [quyết định CTO](../process/cto-decisions-2026-12-20.md), lệch thì CTO thắng và sửa cả hai cùng PR.

---

## 1. Tóm tắt quyết định

| Lớp | Lựa chọn đề xuất | Lý do chính |
|---|---|---|
| Lõi dùng chung trên máy | **Rust**, xuất sang Swift/Kotlin bằng **UniFFI** | Một bản duy nhất cho định dạng mã hóa, danh mục (manifest), giao thức ghép cặp, máy trạng thái — đúng yêu cầu §4.3 và §14.1 về vector kiểm thử chung; hệ sinh thái mật mã đã được kiểm toán. |
| Ứng dụng iOS | **Swift + SwiftUI**, iOS 16+ *(đề xuất cho O9)* | Phần khó nhất đều là native: AVPlayer giải mã theo luồng, Secure Enclave, chống chụp, chạy nền, mạng cục bộ. |
| Ứng dụng Android | **Kotlin + Jetpack Compose**, Android 10 (API 29)+ *(đề xuất cho O9)* | Media3/ExoPlayer DataSource tùy biến, Keystore + BiometricPrompt, FLAG_SECURE, WorkManager. |
| Backend | **Laravel Rust** (framework Laravel viết bằng Rust, trên Axum/Tokio) cho app nghiệp vụ; `token-broker`, `proxy`, `relay` là binary Rust riêng trong cùng workspace Cargo | **Một ngôn ngữ** cho lõi trên máy và toàn bộ server, dùng chung crate định dạng/manifest/vé và vector kiểm thử; có sẵn routing, model kiểu tĩnh kiểm tra lúc build, policy, rate limiting, queue, **workflow bền nhiều ngày**, scheduling, broadcasting, feature flag, mã hóa. *[Chốt ở G1 — framework đang beta 0.x, xem S11 và §7]* |
| Cơ sở dữ liệu | **PostgreSQL** (Multi-AZ) | Giao dịch, khóa lạc quan theo phiên bản chính sách (§9.1), ràng buộc chặt; app nghiệp vụ và `token-broker` dùng schema/tài khoản CSDL riêng. |
| Hàng đợi tác vụ | **Queue của Laravel Rust, driver database (PostgreSQL)**; **Workflows** cho tác vụ kéo dài nhiều ngày | Job ghi cùng giao dịch với dữ liệu nghiệp vụ (không mất job khi Redis khởi động lại); xóa nền 30 ngày và chuyển chủ 7 ngày viết thành workflow có checkpoint, sống qua deploy/khởi động lại. Chuyển sang driver Redis/SQS nếu G3 cho thấy cần. |
| Thời gian thực | **Broadcasting/WebSocket của Laravel Rust (Reverb)**; giai đoạn đầu không dùng Redis | Kênh riêng có xác thực: thu hồi/hết hạn, Cùng online, lease. Thêm Redis khi chạy nhiều máy chủ (§3.7). |
| Hạ tầng/môi trường | **Docker Compose cục bộ toàn backend cho G0** (PostgreSQL, app, token-broker, proxy, relay, reverse proxy; chỉ dữ liệu giả); **staging trên một VPS ARM (Ampere A1) 2 CPU / 4 GB RAM Oracle Cloud Singapore từ đầu G1** chạy backend bằng Docker Compose, dùng thêm OCI Vault, Object Storage, Email Delivery; production tách compartment + host/kernel riêng trước beta thật | D9/D10/D12: beta kín dữ liệu giả/tài khoản thử = staging một VPS được; beta người dùng thật/dữ liệu thật = production, không waiver một VPS. Mua VPS/domain do Smith quyết/chi. Lộ trình ở §3.5, §3.7 và [ADR-0009](../adr/0009-moi-truong-domain-cach-ly.md). |
| Domain | `duetvault.nttung.dev` (`api.`/`app.`/`staging-api.`/`staging-app.`/`mail.`/`staging-mail.`); cookie `__Host-` host-only cấm `Domain`, RP ID đúng host production, staging RP ID `staging-app.duetvault.nttung.dev`, sender production `mail.duetvault.nttung.dev`/staging `staging-mail.duetvault.nttung.dev` SPF/DKIM riêng, DMARC đích `_dmarc.duetvault.nttung.dev` `p=reject; sp=reject; pct=100; aspf=s; adkim=s` ramp none→quarantine pct tăng→reject pct=100 trước beta thật, không phát hành thật pct<100, rua hộp vận hành riêng không ruf, kiểm sp= domain cha; staging mail mặc định không gửi, allowlist còn hạn + `[STAGING]` + cấm OTP/thông báo thật, CAA/DNSSEC/registrar lock+MFA, gỡ DNS trước thả IP | Trước beta thật ghi quyết định registrable domain production riêng; mua domain/thương hiệu thuộc Smith/pháp lý. DMARC reject/strict tại `_dmarc.mail.`/`_dmarc.staging-mail.`, bắt buộc `_dmarc.duetvault.nttung.dev` psd=n sp=reject np=reject trước beta thật, DKIM d=/envelope khớp From, SPF -all (F7); staging allowlist người duyệt/hạn tối đa/trần số, cấm forward/shared, chỉ OTP tài khoản giả, tiêu đề bắt đầu [STAGING], credential phải giới hạn From/người nhận, không giới hạn được thì không gửi ra ngoài trừ quyết định rủi ro tường minh + xoay vòng ngắn + cảnh báo, fail-closed/cảnh báo bất thường/xoay-thu hồi selector (F8). |
| IaC / CI | **Terraform** (provider OCI), **GitHub Actions**, **Fastlane**; image Docker **`linux/arm64`** build trong CI trên runner ARM, đẩy lên OCI Container Registry | Không biên dịch Rust trên VPS (4 GB RAM không đủ và làm chậm dịch vụ); tái lập máy bằng Terraform + cloud-init. |
| Quan sát | **OpenTelemetry** → Grafana (Prometheus/Loki/Tempo); **Sentry** có lọc dữ liệu | Truy vết xuyên app → server → proxy → provider, không chứa dữ liệu nhạy cảm. |

**Phương án dự phòng đã cân nhắc:** Flutter + lõi Rust (flutter_rust_bridge) + plugin native. Tiết kiệm phần UI, nhưng trình phát video giải mã, chống chụp, Keychain/Keystore, mạng cục bộ và chạy nền vẫn phải viết native cho từng nền tảng, nên phần tiết kiệm thực tế nhỏ hơn vẻ ngoài, đổi lại thêm một lớp cầu nối cần bảo trì. Spike so sánh ở G1 (§5, S9) trước khi khóa.

---

## 2. Kiến trúc tổng quan

```
[Thiết bị iOS / Android]
  ├─ UI native: SwiftUI / Jetpack Compose
  ├─ Lớp nền tảng native: trình phát giải mã, chống chụp,
  │    Keychain/Keystore, sinh trắc học, chạy nền, mạng cục bộ
  └─ Lõi Rust (qua UniFFI): định dạng mã hóa, khóa, manifest,
       ghép cặp, máy trạng thái, CSDL két mã hóa, client API, bộ đệm
        │
        ├── HTTPS + WebSocket ──► [app — Laravel Rust]
        │                           ├─ HTTP: tài khoản, OTP, passkey, thiết bị, space,
        │                           │        quyền, lời mời, lease, quota, gói, nhật ký
        │                           ├─ WebSocket: thu hồi/hết hạn/Cùng online
        │                           ├─ queue + workflows: xóa nền 30 ngày, chuyển chủ
        │                           │        7 ngày, đối soát, thông báo, thanh toán
        │                           └─ cấp vé truy cập ≤90 giây, một lần dùng
        │                                    │ gọi nội bộ (mTLS)
        │                                    ▼
        ├── vé truy cập ──► [Dịch vụ Rust riêng — cùng workspace]
        │                           ├─ token-broker: duy nhất giải mã refresh token (OCI Vault)
        │                           ├─ proxy: luồng ciphertext space ⇄ provider, range
        │                           └─ relay: chuyển két (thời gian thực + lưu tạm Object Storage)
        │                                    │
        │        PostgreSQL · Object Storage · OCI Vault · Email Delivery · APNs/FCM
        │                                    │
        │                                    ▼
        │                    Google Drive / OneDrive / iCloud (chờ G1) / cloud ứng dụng
        │
        └── Sao lưu két: đi thẳng từ máy lên Drive / OneDrive / iCloud
```

Nguyên tắc: server **không bao giờ** có khóa nội dung; **mọi quyết định quyền nằm ở app nghiệp vụ**; `proxy`/`relay` thực thi vé đọc theo bất biến §4.4, còn vé phá hủy (xóa/ghi đè) thì proxy/broker phải kiểm online epoch/policy/membership/manifest tại thời điểm thực thi hoặc qua CAS manifest, không kiểm được thì fail-closed — không thực thi chỉ vì vé còn hợp lệ; chỉ `token-broker` chạm vào refresh token cloud; `proxy` chạy nhiều bản/vùng, mở rộng độc lập, với replay cache theo thiết bị và bộ đếm byte hậu-thu-hồi 256 MiB/thiết bị/space là trạng thái dùng chung nguyên tử giữa mọi instance/vùng (hoặc vé gắn một instance/vùng, instance khác từ chối), ngoài hai trạng thái đó proxy không lưu trạng thái nghiệp vụ khác (spec §4.4, §12.1, §14).

**Vì sao vẫn tách `token-broker`, `proxy`, `relay` khỏi app dù cùng ngôn ngữ:**
- `token-broker` giữ quyền dùng khóa trong OCI Vault — tách tiến trình, container và mạng riêng, thông tin xác thực riêng để lỗi ở app không làm lộ token (spec §4.4).
- `proxy`/`relay` chịu tải băng thông lớn, cần mở rộng và giới hạn tài nguyên riêng; viết bằng Axum/Tokio thuần, phụ thuộc tối thiểu, không cần phần full-stack của framework.

**Ranh giới giữa app và các dịch vụ:**
- **Vé truy cập (chính sách đã chọn, định dạng/thuật toán ký chốt bằng ADR G1):** app kiểm tra quyền rồi cấp vé hiệu lực ≤ **90 giây**, **một lần dùng**, tối đa **64 MiB**, gắn space/đối tượng/thao tác/khoảng byte/thiết bị/epoch/policy; ký vé Ed25519/PASETO là **ứng viên chưa chọn**, khóa thiết bị P-256 là ứng viên proof-of-possession G1/G2, ký manifest/gói Ed25519 là đề xuất G2 — ba chỗ tách bạch. Trần server thực thi 4 vé outstanding/thiết bị/space mọi thao tác + 20/tài khoản + cấp ≤60/phút/tài khoản; lease 5 phút làm mới khi còn 50% theo giờ server. Ngữ nghĩa proxy: vé **đọc không kiểm thu hồi online từng request** (PoP canonical payload ràng buộc ticket ID/method/space/object/range/body hash/audience/thời điểm+challenge + replay cache theo thiết bị; replay cache + bộ đếm byte hậu-thu-hồi là trạng thái dùng chung nguyên tử giữa mọi instance/vùng proxy hoặc vé gắn một instance/vùng, ngoài ra proxy không lưu trạng thái nghiệp vụ khác), thu hồi chặn cấp mới ngay nhưng vé đọc cũ sống ≤90 giây và proxy **đếm byte hậu-thu-hồi, cắt ở 256 MiB/thiết bị/space**; vé **xóa/ghi đè kiểm online epoch/policy/membership/manifest hoặc CAS manifest fail-closed**; mọi commit fence (`epoch`, `policy_version`, `membership_version`, `manifest_version`), cách ly epoch cũ TTL ≤7 ngày quota 100% chỉ promote sau mã hóa lại DEK mới trên thiết bị tin cậy + xác minh. Broker tự kiểm chủ/space/đối tượng/thao tác/đích từng vé, vé đọc không thành quyền xóa. Cấm quảng bá thu hồi tức thời; phiên khóa ≤5 phút. **H1/H2/H3:** đếm byte kích hoạt tại commit thu hồi, vé tiêu thụ sau tính toàn bộ khoảng và stream in-flight vắt qua thu hồi tính phần chưa phục vụ vào trần 256 MiB/thiết bị/space + 1,25 GiB/tài khoản, đặt chỗ toàn bộ khoảng không hoàn, khóa (thiết bị, space, membership_version/epoch), outstanding gồm in-flight tới truyền xong/abort/deadline không vượt hạn vé (proxy abort tại deadline, slow-stream không kéo dài), 4 slot gồm in-flight ×64 MiB bảo đảm cấu trúc khi feed vô hiệu hóa chậm; tiêu thụ vé một giao dịch nguyên tử trên kho nhất quán mạnh (kho toàn cục hoặc vé gắn instance/vùng, ADR G1 chọn bằng S10), kho lỗi fail-closed kể cả đọc, retry mơ hồ coi đã tiêu thụ, cấp vé nguyên tử 4/20/60; phá hủy tuyến tính hóa trong giao dịch CSDL kiểm fence/membership/policy/trạng thái tin cậy thiết bị actor/trạng thái tài khoản/trạng thái phiên + ghi trạng thái, cấm check-then-act, grant reauth tiêu thụ nguyên tử cùng giao dịch mọi enum nhạy cảm, kiểm fence/actor tại commit, xóa provider bước hai idempotent allowlist chỉ-xóa, ghi đè đối tượng mới + CAS. **H5/H6:** nghi lộ fail-closed theo vật liệu, VMK/khóa bọc nghi lộ áp F3 xoay epoch/DEK + mã hóa lại cấm chỉ bọc lại trừ chứng minh G2 DEK không thể đã mở, thuật toán G2; sequence/neo chống rollback, máy mới không neo hạn chế fail-closed, xác nhận chủ chỉ mở phá hủy kèm đối chiếu sequence/hash/fence qua kênh độc lập, báo fork chỉ đóng băng khi có cặp biên nhận/manifest head ký mâu thuẫn cùng sequence đã kiểm chứng (chữ ký người báo một mình không đủ, chống lạm dụng tần suất/dedupe), ký/hash G2. **H4/H7:** cựu thành viên mặc định không gửi trừ bảng quy tắc đóng CTO; enum nhạy cảm đóng server thực thi, không enum = từ chối, ma trận G1 chỉ siết thêm/nới có lý do (spec §4.4). Cấp vé/lease tuyến tính hóa cùng giao dịch kiểm membership/epoch/policy/state/trạng thái tin cậy của thiết bị thực thi (actor device trust), trạng thái tài khoản và trạng thái phiên/trần 4/20/60 gồm in-flight, hạn từ điểm tuyến tính hóa (F1); mọi commit upload/manifest kiểm state+membership+policy+fence+trạng thái tin cậy của thiết bị thực thi (actor device trust), trạng thái tài khoản và trạng thái phiên, phá hủy cũng kiểm actor trong giao dịch tuyến tính hóa, chuyển Deleted/RecoveryHold/Locked/thu hồi bump fence/state_version/sequence, commit bay lệch từ chối/cách ly, purge quét orphan (F2); vé/PoP ràng buộc account/membership_version/audience/phiên bản đối tượng/hash ciphertext/epoch/policy, ID không tái dùng, exactly-once outstanding (F9); bound 256 MiB/thiết bị/space và 1,25 GiB/tài khoản vé cầm trước thu hồi (F10/B3); grant tiêu thụ nguyên tử cùng giao dịch mọi enum nhạy cảm (không chỉ phá hủy), kiểm fence/actor tại commit (H7/B4); H5 khớp nhiều dòng áp dòng chặt nhất, mất máy mặc định DEK/VMK-wrap có thể đã mở trừ chứng minh ngược kiểm chứng được (B6/F3); `Locked` nghi lộ/khóa tài khoản: vé cũ không phục vụ byte mới qua proxy+relay, kiểm online/feed vô hiệu hóa/cắt `kid` bắt buộc, không kiểm được fail-closed 0 byte mới; `Frozen` (H6/B5): chặn commit/ghi/cấp vé ghi thường, đọc nhánh fork hạn chế ở mốc neo chung đã xác minh, thu hồi/xóa khẩn cấp/phòng thủ vẫn đi, mở chỉ sau đối chiếu B1 + chọn nhánh kiểm toán.
- **Gọi nội bộ:** job/workflow của app gọi `token-broker` qua API nội bộ có mTLS, kèm khóa idempotency. Kiểu dữ liệu vé và yêu cầu nội bộ nằm trong một crate dùng chung (`contracts`), nên lệch hợp đồng bị bắt lúc build thay vì lúc chạy.
- **Dữ liệu:** `token-broker` có schema riêng (bảng token đã mã hóa) với tài khoản CSDL riêng; app chỉ lưu tham chiếu đến kết nối cloud, không đọc được token.

---

## 3. Lựa chọn công nghệ chi tiết

### 3.1. Mật mã (lõi Rust) — *[Chốt ở G2, bắt buộc thẩm định độc lập]*

Thiết kế đầy đủ (cây khóa, khóa space theo epoch, bảo vệ siêu dữ liệu) nằm ở **spec §4.3a**. Bảng dưới là lựa chọn thư viện để hiện thực nó.

| Nhu cầu | Ứng viên | Ghi chú cần kiểm chứng |
|---|---|---|
| Mã hóa tệp lớn, **truy cập ngẫu nhiên** để tua video | (a) Thư viện cài đặt cấu trúc STREAM/Streaming AEAD có hỗ trợ seek (ví dụ crate `aead` stream của RustCrypto, hoặc định dạng/thư viện `age` có đọc seek); (b) Tink Streaming AEAD (AES-GCM-HKDF) | Yêu cầu: không tự ghép nonce/chunk (spec §4.3). Chọn thư viện có API seek sẵn và đã được review; nếu không có trên Rust thì cân nhắc Tink qua binding. libsodium `secretstream` **không** phù hợp cho tua vì chỉ đọc tuần tự. |
| Khóa danh tính, ký manifest/gói chuyển két | X25519 + **Ed25519 là đề xuất G2** (`x25519-dalek`, `ed25519-dalek`); chừa chỗ ML-DSA-65 (`libcrux-ml-dsa` hoặc `aws-lc-rs`) cho chữ ký lai | Lưu ở dạng được bọc bởi khóa phần cứng (xem dưới). ADR-0006 giữ Đề xuất, không khóa crypto trước thẩm định G2. |
| Ký vé truy cập | **Ed25519/PASETO là ứng viên**, chưa chọn | Chốt bằng ADR ở G1 theo chính sách vé §2/spec §4.4; không bắt buộc Ed25519. |
| Khóa thiết bị / proof-of-possession | **P-256 là ứng viên** | Chốt G1/G2 cùng định dạng vé, canonical payload và replay cache theo thiết bị. |
| Bọc khóa space cho thiết bị thành viên | **HPKE (RFC 9180) với KEM lai X25519 + ML-KEM-768** (X-Wing) — `hpke-rs` + `libcrux-ml-kem` (ML-KEM đã kiểm chứng hình thức) | Hậu lượng tử từ bản đầu; gắn với danh tính khóa đã xác minh (FR-05). Kiểm tra tương thích giữa các thư viện bằng vector kiểm thử. |
| Dẫn xuất từ mật khẩu két | **Argon2id** (`argon2` crate) | Tham số đo trên máy thấp nhất (O9) ở G3. |
| Kênh ghép cặp chuyển két | **Noise Protocol** (`snow`), mẫu có PSK từ QR; trộn bí mật ML-KEM-768 vào PSK | QR chứa bí mật ngẫu nhiên đủ mạnh → không cần PAKE; nếu cho nhập mã ngắn thì dùng PAKE (CPace/SPAKE2). Lớp ML-KEM chống thu thập để giải mã sau. |
| Khóa gắn phần cứng | iOS Secure Enclave / Android Keystore (StrongBox nếu có) | **Lưu ý:** Secure Enclave chỉ hỗ trợ **P-256**, không có X25519/Ed25519. Thiết kế ứng viên: khóa P-256 phần cứng dùng để ký yêu cầu API/proof-of-possession (§4.4) và bọc khóa E2EE, chốt G1/G2; khóa X25519/Ed25519 sinh trong lõi Rust, lưu đã bọc. |
| Đường truyền | Mức TLS tối thiểu chưa chốt (ứng viên: chỉ TLS 1.3, hoặc TLS 1.2+); chốt kèm kiểm thử tương thích provider/thiết bị ở G1 và thẩm định G2. Trong lúc chờ: không kết nối nào dưới TLS 1.2, ưu tiên TLS 1.3 + trao đổi khóa lai X25519MLKEM768 nơi nền tảng/provider hỗ trợ, ghim khóa có pin dự phòng. | Đo hỗ trợ thực tế trên iOS 16+/Android 10+ và provider ở G1. Tiêu chí chốt: tương thích provider (Drive/OneDrive, cloud ứng dụng) và thiết bị ở mức hệ điều hành tối thiểu, hỗ trợ trao đổi khóa lai X25519MLKEM768 và ghim khóa có pin dự phòng, hành vi khi provider/thiết bị không đạt mức chọn, và kết luận thẩm định G2; không hạ xuống dưới TLS 1.2 trong bất kỳ trường hợp nào. |
| Đệm kích thước tệp | Padmé (tự cài trong lõi, vài chục dòng, có vector kiểm thử) | Phần tăng tối đa khoảng 12%. |
| Bảo vệ khóa trong bộ nhớ | `zeroize`, `secrecy` | Không `Debug`/log được kiểu chứa khóa. |
| CSDL két trên máy | SQLite + **SQLCipher** qua `rusqlite`, hoặc SQLite thường + mã hóa trường trong lõi | Có journal/WAL, kiểm tra toàn vẹn khi khởi động (§12.1). |

**Kiểm chứng:** fuzz (`cargo-fuzz`) trình đọc mọi định dạng; mô hình Tamarin hoặc ProVerif cho ghép cặp, cấp khóa space và đổi epoch; kiểm tra thời gian hằng cho đường xử lý bí mật.

Bộ **vector kiểm thử** cho định dạng tệp, manifest, sao lưu và gói chuyển két nằm trong repo, chạy trong CI cho Rust (máy và server), iOS, Android. Server dùng trực tiếp crate định dạng của `/core` khi cần đọc trường không mã hóa của manifest (phiên bản, chữ ký).

### 3.2. iOS

| Chức năng | Công nghệ |
|---|---|
| UI | SwiftUI (UIKit ở chỗ cần, ví dụ lớp che chụp màn hình) |
| Phát video giải mã theo luồng | AVPlayer + `AVAssetResourceLoaderDelegate` (scheme tùy biến, cấp dữ liệu theo range sau khi lõi Rust giải mã và xác thực từng phần) |
| Khóa và sinh trắc học | Keychain, Secure Enclave, LocalAuthentication; `biometryCurrentSet` |
| Chống chụp/ghi | `UIScreen.isCaptured` / `sceneCaptureState`, `userDidTakeScreenshotNotification`; kỹ thuật che lớp hiển thị chỉ dùng sau đánh giá App Review (R3) |
| Chọn/xóa ảnh | PHPicker; PhotoKit cho xóa có xác nhận |
| Chạy nền | Background `URLSession` cho upload/download ciphertext; `BGTaskScheduler` cho sao lưu |
| Chuyển két cục bộ | Network.framework + Bonjour (cần quyền Local Network) |
| Mua trong app | StoreKit 2; server xác minh qua App Store Server API |
| Passkey | AuthenticationServices |

### 3.3. Android

| Chức năng | Công nghệ |
|---|---|
| UI | Jetpack Compose |
| Phát video giải mã | Media3 ExoPlayer + `DataSource` tùy biến gọi lõi Rust |
| Khóa và sinh trắc học | Android Keystore (StrongBox nếu có), BiometricPrompt với CryptoObject, `setInvalidatedByBiometricEnrollment` |
| Chống chụp/ghi | `FLAG_SECURE`; `Activity.ScreenCaptureCallback` (Android 14+) |
| Chọn/xóa ảnh | Photo Picker; `MediaStore.createDeleteRequest` |
| Chạy nền | WorkManager (+ foreground service khi chuyển két/upload lớn) |
| Chuyển két cục bộ | NSD (mDNS) + socket TCP/QUIC trên cùng Wi‑Fi; tương thích Bonjour phía iOS |
| Mua trong app | Google Play Billing; server xác minh qua Play Developer API |
| Passkey | Credential Manager |

### 3.4. Backend

**App nghiệp vụ — Laravel Rust** *(phiên bản 0.x, ghim chính xác trong `Cargo.lock`)*

| Phần việc | Dùng sẵn trong framework | Tự bổ sung |
|---|---|---|
| Tài khoản, OTP email | Authentication, verification, mail, rate limiting, hashing | Luồng OTP không mật khẩu (framework thiên về đăng nhập mật khẩu/phiên cookie) |
| Passkey | — | **`webauthn-rs`** |
| Thiết bị, phiên ký bằng khóa thiết bị | Middleware, requests | Middleware xác minh chữ ký khóa thiết bị (**P-256 là ứng viên G1/G2**, crate `p256` chỉ là ứng viên tương ứng — chưa khóa middleware/loại khóa thiết bị trước ADR G1), chống phát lại; “thiết bị tin cậy + xác thực lại” cho thao tác nhạy cảm (§4.4) |
| Space, lời mời, ma trận quyền | Models (cột kiểu tĩnh), authorization policies, validation | Khóa lạc quan: cột `policy_version` + UPDATE có điều kiện |
| Lease, quota, gói, nhật ký | Models, cache, events | — |
| Xóa nền 30 ngày, chuyển chủ 7 ngày | **Workflows** (bước chạy một lần, checkpoint, ngủ nhiều ngày) | Thao tác lưu trữ gọi qua `token-broker` |
| Đối soát, dọn mồ côi | Scheduling, queues | — |
| Thông báo | Notifications (mail, SMS, Slack) | **Kênh push APNs/FCM** tự viết (ví dụ crate `a2` cho APNs, FCM HTTP v1 qua HTTP client) |
| Thời gian thực | Broadcasting, WebSocket | Xác thực kênh theo thiết bị |
| Thanh toán | HTTP client | Xác minh App Store Server API / Google Play Developer API (không có thư viện chính thức cho Rust) |
| Feature flag | Feature flags | Đẩy cờ liên quan xuống `proxy`/`relay` qua vé hoặc cấu hình |
| Quan sát | Tracing, logging | Xuất OpenTelemetry |
| Trang quản trị nội bộ | Inertia (React) | Tự xây trang tối thiểu, không có quyền đọc bí mật |

App phục vụ ứng dụng di động qua **API JSON**; phần Inertia/React chỉ dùng cho trang quản trị nội bộ (nếu cần).

**Dịch vụ Rust riêng** (cùng workspace Cargo; axum + tokio + hyper, reqwest, client S3-compatible (`object_store` hoặc `aws-sdk-s3` trỏ tới endpoint tương thích S3 của OCI) cho Object Storage, gọi OCI Vault qua REST có ký request, `quinn` nếu dùng QUIC)

| Dịch vụ | Trách nhiệm | Ghi chú |
|---|---|---|
| `token-broker` | Giải mã refresh token bằng khóa trong OCI Vault, làm mới access token, thực hiện thao tác provider theo danh sách cho phép (chép khi chuyển chủ, liệt kê để đối soát, xóa) | Mạng riêng, IAM tối thiểu, không API xuất refresh token, nhật ký kiểm toán mọi lần dùng khóa (OCI Audit). *[Chốt ở G1/G2]* cách proxy dùng quyền provider: hoặc proxy xin access token ngắn hạn chỉ giữ trong bộ nhớ, hoặc mọi luồng đi qua broker — đánh đổi giữa hiệu năng và phạm vi lộ token. |
| `proxy` | Luồng ciphertext space, range request, upload hai pha | Xác minh vé + PoP/replay, đếm byte hậu-thu-hồi cắt 256 MiB/thiết bị/space, vé phá hủy kiểm online epoch/policy/membership/manifest hoặc CAS fail-closed; replay cache + bộ đếm byte hậu-thu-hồi là trạng thái dùng chung nguyên tử giữa mọi instance/vùng (hoặc vé gắn một instance/vùng, instance khác từ chối), ngoài hai trạng thái đó không lưu trạng thái nghiệp vụ khác; backpressure; nhiều vùng. Proxy từ chối `kid` khóa ký vé cũ sau cutover khi xoay khóa (F10); outstanding gồm in-flight tới truyền xong/abort/deadline không vượt hạn vé, abort tại deadline. |
| `relay` | Chuyển két thời gian thực và lưu tạm | Object Storage, lưu tạm TTL 7 ngày từ tải xong một phiên không gia hạn ≤3/30 ngày, relay ≤24 giờ ≤3 phiên/24 giờ, khai báo relay trần 5 GiB + `manifest_digest` (chỉ ràng nhất quán, chống khai khống chờ G2), trần gói ciphertext két khai báo +5% +16 MiB, promote cửa sổ hủy 24 giờ tổng 7+7 ngày; chỉ máy đích tải về, nguồn mất/thu hồi đích nhận trong TTL, đích mất/thu hồi hủy/xóa; relay từ chối `kid` khóa ký vé cũ sau cutover khi xoay khóa, phiên ký khóa cũ hết hiệu lực tại cutover (F10). |

Thành phần ngoài: OCI Email Delivery, APNs/FCM, OCI Object Storage, OCI Vault.

**Đường lùi nếu Laravel Rust không qua S11:** giữ nguyên cấu trúc, thay framework bằng **Axum + sqlx** và thư viện hàng đợi (ví dụ `apalis`) — chi phí chuyển thấp vì framework vốn chạy trên Axum/Tokio và logic nghiệp vụ được giữ trong crate `domain` không phụ thuộc framework (xem §4). Phương án Laravel PHP + Rust (bản 1.1 của tài liệu này) vẫn còn nếu đội muốn hệ sinh thái đã ổn định.

**Số chuẩn và giới hạn code:** quota byte canonical 5 GiB, buffer 2 GiB, đặt chỗ TTL 24 giờ, trần phụ thành viên 25%, reauth/OTP/assertion/grant, đổi email, thêm thiết bị, sao lưu, chuyển két, đóng tài khoản, suất owned 1/joined 3, nhật ký/thông báo và trần sổ lấy spec §14.2/quyết định CTO, không tự đặt hằng số lệch. **Trạng thái làn khẩn cấp:** đã thực thi ở hai operation ledger domain (ghi thường dừng `cap - reserve`, kind khẩn cấp ghi tới `cap`); chưa checkpoint/compaction/archival, hạn mức phụ, trần byte, fail-mode nhật ký bảo mật, tombstone HMAC và nối production; operation ledger bất biến vĩnh viễn, chạm `cap` thật mới chặn mọi ghi. Enum nhạy cảm đóng H7 đã ratify (spec §4.4); ma trận đầy đủ chốt G1 chỉ siết thêm hoặc nới có lý do. Bổ sung F3–F6: DEK có thể đã mở xoay epoch/DEK mọi space liên quan + purge xác minh/giữ Locked + thu hồi trước phân phối khóa mới, VMK/khóa bọc nghi lộ áp F3 xoay epoch/DEK + mã hóa lại, cấm chỉ bọc lại trừ chứng minh G2 DEK không thể đã mở; xác nhận chủ chỉ mở phá hủy kèm đối chiếu sequence/hash/fence qua kênh độc lập, neo sao lưu cũ chỉ xem/xuất, bằng chứng fork là cặp biên nhận commit/manifest head có ký mâu thuẫn cùng sequence đã kiểm chứng (chữ ký người báo một mình không đủ, trần tần suất nộp-không-đạt/dedupe chống lạm dụng) mới chuyển `Frozen` + bump fence (`Frozen` (H6/B5): chặn commit/ghi/cấp vé ghi thường, đọc nhánh fork hạn chế ở mốc neo chung đã xác minh, thu hồi/xóa khẩn cấp/phòng thủ vẫn đi, mở chỉ sau đối chiếu B1 + chọn nhánh kiểm toán); cựu thành viên thủ công/dispatch/subscription khác push token (B2), `SendFormerMemberNotice` yêu cầu/phê duyệt chủ space máy chính + reauth hoặc ops xác thực tươi, tách người yêu cầu, tài khoản thường/thành viên/cựu thành viên không phê duyệt chéo; enum interim fail-closed + grant hash tham số chuẩn hóa/fence/phiên bản đích, grant tiêu thụ nguyên tử cùng giao dịch mọi enum nhạy cảm (không chỉ phá hủy), kiểm fence/actor tại commit (H7/B4), PromoteVaultTransfer luôn tươi + CancelEmailChange/LockAccount; H5 khớp nhiều dòng áp dòng chặt nhất, mất máy mặc định DEK/VMK-wrap có thể đã mở trừ chứng minh ngược kiểm chứng được (B6/F3); `Locked` nghi lộ/khóa tài khoản: vé cũ không phục vụ byte mới qua proxy+relay, kiểm online/feed vô hiệu hóa/cắt `kid` bắt buộc, không kiểm được fail-closed 0 byte mới (spec §4.4/§9.1/§11, CTO mục 4/7/10/11/16 phụ lục B1–B6).

**Provider adapter:** một trait Rust chung + bảng năng lực, nằm trong `token-broker`/`proxy` (app chỉ biết tên provider và trạng thái kết nối); Google Drive API v3 (`drive.file` hoặc `drive.appdata` — chốt ở G1), Microsoft Graph (App Folder), CloudKit Web Services cho iCloud (spike, giả định không đạt). Kiểm thử hợp đồng chạy hằng đêm với tài khoản thử.

### 3.5. Vận hành và chất lượng

- **Môi trường (D9–D12, [ADR-0009](../adr/0009-moi-truong-domain-cach-ly.md)):** G0 bằng chứng Docker Compose cục bộ toàn backend, chỉ dữ liệu giả; staging trên VPS từ đầu G1 + smoke trước kết luận S6/S10/spike server thật, một VPS Singapore chỉ cho dev/staging/beta kín dữ liệu giả/tài khoản thử. Beta người dùng thật/dữ liệu thật = production: tách compartment đồng thời cloud account/project, IAM, mạng/VPC/firewall, backup vault + khóa sao lưu, CI environment + credential triển khai, cơ sở dữ liệu, secret, khóa ký vé, OAuth client, bucket, email gửi, push credential, DNS zone/delegation, observability/log sink/alert, quyền admin/break-glass, và **host/kernel riêng** trước khi mở; **không waiver** bằng chấp nhận rủi ro một VPS. Cổng phát hiện dữ liệu thật trong staging: quét/phân loại định kỳ, phát hiện thì khóa staging, di trú qua đường được duyệt hoặc xóa có xác minh, xoay credential, rà soát rồi mới mở lại. Domain `duetvault.nttung.dev`; cookie production `__Host-` host-only `Secure` `Path=/` cấm `Domain`; RP ID đúng host production, staging RP ID `staging-app.duetvault.nttung.dev`; sender production `mail.duetvault.nttung.dev`/staging `staging-mail.duetvault.nttung.dev` SPF/DKIM/DMARC strict `aspf=s; adkim=s` (DMARC đích `p=reject; sp=reject; pct=100; aspf=s; adkim=s`, ramp none→quarantine pct tăng→reject pct=100 trước beta thật, không phát hành thật pct<100, rua riêng không ruf, kiểm sp= domain cha; staging mail mặc định không gửi, allowlist còn hạn + `[STAGING]`, cấm OTP/thông báo thật, trần tần suất/nhật ký/dữ liệu giả); CAA/DNSSEC/registrar lock+MFA; gỡ DNS/delegation trước, chờ hết TTL/xác minh, rồi mới thả IP/hosting. Kiểm thử âm môi trường theo quyết định CTO mục 2 (cookie Domain cha, passkey chéo môi trường, DKIM/SPF/DMARC alignment, DNS treo, credential/CI staging chạm production, canary dữ liệu thật trong staging). DMARC từng subdomain gửi + staging mail siết F7/F8 như hàng Domain §1; vật liệu vận hành khóa ký vé/credential cloud-broker/KMS/pepper/khóa ký biên nhận xoay/thu hồi kèm thu hồi phiên/token (F10, data-map mục 8).
- **CI/CD:** GitHub Actions (trạng thái 24/12/2026: Mốc code `f26a96f` đã push (trước commit đồng bộ docs này), AC 25/24/20/0; PG17 thật Dot áp `0000–0024`, ledger 24 (PR #19 fixture merge `4c7c2a5`); schema `0025–0032` đã push nhưng CHƯA proven trên PG17 thật, chờ Dot chạy lại + cross-review, finding Dot chưa đóng. Finding Dot đã sửa phía code/checker, chưa đóng tới khi Dot chạy lại PG17 thật + cross-review: preflight `0025–0027` derivation (`99beda7`+`50ab084`, bổ sung conkey first-reference + simple CASE searched theo quan sát PG17 thật `c170fc2` — sửa theo quan sát không phải đã áp/proven), BLOCK `0024` COMMIT genesis→slice `0029`, account-lock validator→`0030`, fixture publication admin disposable (`afb125d`/`489836b`), legacy pending provenance domain `45af141` (không slice SQL), recovery-revoke→`0031`, trục thao tác cuối + begin đầu tiên→`0032` (`567844a`…`f9c4d69`, checker 6427/2642 đo lại 24/12/2026). Schema `0020–0032` append-after-grants, registry 36 mã công khai. Adapter/endpoint fake/in-memory: grant/evidence/token bind phiên presenter fail-closed generic (`cfd1521`, `02a9c63`, `aa10d9e`, `e0b6b80`, `155bbe4`), endpoint chuyển két mười một thao tác đơn presenter một `public_code` generic (`970eef8`…`c4ce8a7`, effectuate `c33a2f4`/`814a942`) + một composite presenter generic (`de5dede`/`f26a96f`): `effectuate_promotion` chỉ presenter máy đích phiên sống trong critical section, binding suy từ scope, chữ ký không tham số binding/`Option`/policy, token tiêu hao cùng transaction promote/complete, cấm giữ token qua request, exact-retry `AlreadyApplied` không token; đường effectuate sessionless cho scheduler cố ý không tồn tại theo thiết kế (dummy binding = brick lần chuyển; scheduler chỉ observe/expire + fail/invalidate/cleanup), residual cũ đóng bằng quyết định thiết kế, không phải việc còn thiếu, không tuyên bố đã hỗ trợ sessionless; composite fake `effectuate_promote_complete` một-lần-gọi presenter máy đích, staged transfer + prepared promote, một commit point, lỗi generic `vault.transfer_not_available`, abort giữ nguyên hai aggregate + ba operation id không cháy, exact-retry không ack partial, không heal, outcome không token/`AlreadyApplied`, sổ grant nguyên tử thêm trục phiên presenter + nối revoke/enroll phê duyệt hai pha mô phỏng CAS (`b373971`, `053e796`, `6c1e8d6`; không phải transaction DB), kho dev bind phiên bảy thao tác (`59dd569`) hợp nhất một `SessionLedger` dùng chung bundle+kho dev (`52080ec`; chỉ chung khi inject cùng handle, register qua kho dev không kiểm `Revoked`), facade login fake qua bundle kiểm `Revoked`, register một sổ rồi mới mint scope (`ed4bc6a`; không tự xác thực, chưa policy TTL phiên), logout presenter bind bộ ba generic/idempotent (`96e450d`), rate-limit phát hành OTP fake ba trục email/thiết bị/IP nối issuance, exact-retry bypass limiter, generic `otp.not_available` (`4f26a78`…`542f2c6`; chưa mail/mã/HMAC/lookup, chạm trần không phải lockout), retention sổ phiên prune bản ghi hết hạn kèm register chống brick fail-closed (`e3aaf46`…`1b162e8`; chỉ prune kèm register, tombstone chưa hết hạn vẫn chiếm trần tới `expires_at`, đồng hồ lùi có thể hồi sinh bản ghi chưa prune, chưa hết brick tuyệt đối, chưa policy TTL phiên thật), facade genesis fake hai store prepare/commit chỉ `plan_account_creation` mint phía app (`c2fad5c`, `bb06282`), sealed wrapper ledger-from-plan bind account+operation (`088482e`), exact-retry genesis ack receipt bind ceremony hai phía generic (`7fb4605`, `8896a7d`), bundle bind operation genesis không ack transplant khác operation (`2254616`; nguyên tử chỉ ở hai store, caller drop outcome là genesis nửa vời, không duy nhất toàn cục email/thiết bị/operation, transplant cùng operation khác intent còn residual, khẳng định ceremony/OTP/vault là kỷ luật call-site), rate-limit genesis fake hai trục thiết bị/IP (≤5/≤20 mỗi giờ, cửa sổ trượt nửa mở `(now − 3_600, now]`, không trục email/toàn cục tránh khóa-nạn-nhân/tự DoS) đứng trước facade, admission đầu tiên, tiêu hao không hoàn/không reset khi thành công, exact-retry bypass limiter, generic `account.creation_not_available` (`0ab6dc4`; chạm trần không phải lockout), component rate-limit login attempt fake hai trục thiết bị/IP (≤20/≤60 mỗi giờ, không trục email/tài khoản tránh khóa-nạn-nhân/oracle liệt kê, không đếm OTP/khóa khôi phục, generic `auth.not_available`, không hoàn/không reset/không bypass) CHƯA nối dây — không consumer ngoài export `lib.rs`, không nối facade login (chạm trần không phải lockout), BLOCK expose HTTP genesis/login vẫn nguyên tới khi có xác thực thật + persistence/đa tiến trình/suy digest-proxy/chống lạm dụng tầng HTTP, grandfather fail-closed không API backfill (`fd2893c`/`8830056`: exact-retry không ack, slot pending không chữa đầu sổ cũ; residual grandfather CÒN MỞ tới G1, quần thể >0 là quyết định Smith + slice provenance riêng, không tuyên bố quần thể thật = 0), preflight G1 grandfather (`875ad97`..`f67c27d`: `GRANDFATHER_PREFLIGHT_COUNT_SQL` read-only một SELECT hai count + evaluator fail-closed chỉ (0,0) qua + hợp đồng executor; CHƯA chạy PG17 thật/quần thể thật, chưa executor thật, residual còn mở, preflight = 0 không chứng minh mọi đầu sổ load được), endpoint hệ thống sessionless fake/in-memory bốn thao tác chuyển két (`bb5126f`/`313ffce` confirm relay cleanup hai khẳng định tươi riêng; `0f8f01c`/`bd88e66` observe/fail/invalidate assertion worker riêng không hoán đổi compile-time; actor snapshot đúng `None`, cửa sổ 900s, sàn `observed_at >= last_event_at`, generic `vault.transfer_not_available`, exact-retry cần assertion tươi; không phải auth worker thật, không suy ra HTTP/router) — BLOCK sub-scope worker còn lại chưa đóng (auth worker/scheduler thật G1, xác minh xoá relay vật lý thật), effectuate sessionless không còn là mục chờ mở (đóng bằng quyết định thiết kế ở trên), mint assertion là kỷ luật call-site, caller gọi thẳng domain vẫn qua, fail cause là khai báo worker không phải bằng chứng độc lập, invalidate dựa snapshot server-asserted, CAS/audit/outbox là nghĩa vụ caller, NoChange/AlreadyApplied nội bộ cấm expose HTTP, timing/rate-limit worker chưa xử lý, workspace 3.160 test. Composite thật G1 chưa có (PostgreSQL CAS hai hàng/audit/outbox/operation ledger/ack mất-response chưa có; fake chỉ là atomicity một tiến trình dưới Mutex); presenter nguồn + actor `None` chưa expose, còn BLOCK chờ quyết định riêng; endpoint đơn/token giữ qua request chưa bị type chặn (caller vẫn gọi thẳng domain/endpoint đơn được, kỷ luật transaction), composite là đường wiring mới, thu hẹp/gỡ endpoint đơn là follow-up; exact-retry không ack hai tầng (đơn trả `AlreadyApplied` không token, composite không ack/heal partial); effects đúng một lần + mint scope là kỷ luật call-site, snapshot server-asserted, panic/OOM + mutex poison fail-closed, không crash-atomicity, timing side-channel chưa xử lý, tripwire `compile_fail` chỉ chặn đúng tên `effectuate_promotion` arity 3–6; không suy ra HTTP/router/DB thật. Toàn bộ fake/in-memory một tiến trình/Mutex, mất khi restart: app chưa nối DB, chưa HTTP/DTO/credential/token/cookie thật, executor production chưa có, crypto chưa khóa, G0 chưa ký, không tick gate. PR #17 đã merge (`6f96c50`; chỉ ghi nhận đã merge, không suy ra CI xanh/kết quả thiết bị); Dependabot #8 đang HOLD và #18 (Gradle) chưa có verdict; fix P0 Docker/P1 `dev.sh`/planner/closure-audit purge/CI PG17 đã vào main, chờ Dot cross-review; residual G1/G2 còn nguyên); build có ký; SBOM (Syft), quét lỗ hổng (Grype/Dependabot, `cargo audit`/`cargo deny`); Clippy; Fastlane đẩy TestFlight / Play Internal Testing; triển khai backend kiểu rolling + feature flag.
- **Kiểm thử:** unit + vector kiểm thử (lõi Rust), kiểm thử HTTP song song của Laravel Rust cho route/middleware/policy, kiểm thử workflow (ngắt giữa chừng, deploy giữa chừng), UI test (XCUITest / Compose test), kiểm thử hợp đồng provider, kiểm thử tải proxy/relay (k6), tiêm lỗi (provider 429/503, mất vùng, tắt app giữa chừng) theo G4.
- **Sao lưu server:** WAL-G hoặc pgBackRest đẩy WAL liên tục + bản đầy đủ hằng ngày lên Object Storage ở **vùng khác** (ví dụ Tokyo), mã hóa trước khi gửi; boot volume backup của OCI, diễn tập khôi phục hằng quý (**mục tiêu đã chốt CTO O10: RPO ≤ 15 phút, RTO ≤ 4 giờ**; WAL liên tục không hoãn tới G3 — G3 chỉ đo P50/P95/SLO và kiểm chứng đạt mục tiêu, không cam kết công khai trước G6).

### 3.6. Các lựa chọn công nghệ còn lại

Các mục 3.1–3.5 đã chọn phần lõi. Bảng dưới là những lựa chọn còn trống, chia theo thời điểm phải chốt. Mỗi dòng có đề xuất mặc định để không chặn việc; chỉ đổi khi spike hoặc số đo cho lý do.

**Nhóm A — chốt ở G0 (trước khi viết code, vì ảnh hưởng mọi thứ phía sau)**

| Hạng mục | Đề xuất | Phương án khác | Ghi chú |
|---|---|---|---|
| Kiến trúc trong app iOS | SwiftUI + Observation, MVVM, Swift Concurrency; DI bằng khởi tạo thủ công | The Composable Architecture (TCA) | Ít phụ thuộc ngoài, dễ kiểm toán. |
| Kiến trúc trong app Android | Compose + MVVM, Coroutines/Flow, Hilt | Koin | Theo khuyến nghị chính thức của Android. |
| Ai làm mạng trên máy | Lõi Rust làm API thường (`reqwest` + `rustls`); **tải lên/tải về lớn và chạy nền dùng API của hệ điều hành** (background `URLSession`, WorkManager) trên tệp đã mã hóa | Mọi thứ qua lõi Rust | iOS chỉ cho chạy nền đáng tin qua `URLSession`; tệp chờ tải lên luôn là ciphertext. |
| Biên dịch lõi Rust cho mobile | `uniffi-bindgen`, `cargo-ndk` (Android), XCFramework (iOS); phát hành dưới dạng Swift Package và AAR nội bộ | Tự viết script | Cache build trong CI (S8 đo thời gian). |
| Vùng | **OCI Singapore (ap-singapore-1)** làm vùng chính; vùng nhận sao lưu: Tokyo hoặc Mumbai | — | Đã chốt Singapore. Vùng dự phòng chạy dịch vụ chốt ở G3. |
| Quản lý bí mật | OCI Vault (khóa + secret); khóa ký app trong kho riêng của CI (GitHub Environments có duyệt) | HashiCorp Vault | Không để bí mật trong repo, image Docker hay biến môi trường build công khai. |

**Nhóm B — chốt bằng spike ở G1–G3**

| Hạng mục | Đề xuất | Phương án khác | Chốt khi |
|---|---|---|---|
| Xác thực app chính thức | **App Attest** (iOS) + **Play Integrity** (Android) cho đăng ký thiết bị và thao tác nhạy cảm | Chỉ dùng chữ ký khóa thiết bị | G1 — đo tỷ lệ máy thật bị từ chối; không được khóa người dùng hợp lệ ra ngoài. |
| Tạo bản tối ưu ảnh/video (FR-07) | Trên máy: VideoToolbox/`AVAssetExportSession` (iOS), Media3 Transformer (Android); video H.264 để tương thích chéo, HEVC khi cả hai máy hỗ trợ; ảnh HEIC/JPEG + ảnh thu nhỏ | Nén trên server | **Không nén trên server** vì server không có bản rõ. Chốt định dạng và bitrate ở G3. |
| Giao thức proxy/relay | HTTP/2 qua TLS; WebSocket cho relay | HTTP/3 (QUIC) | G3 — chỉ chuyển nếu đo trên mạng di động thấy lợi rõ. |
| Cân bằng tải và chống tấn công | Giai đoạn đầu: Caddy trên VPS + Security List chỉ mở 443; khi mở rộng: OCI Load Balancer + OCI WAF, hoặc Cloudflare phía trước API | Cloudflare cho cả proxy | G3 — proxy/relay chuyển dữ liệu lớn, cân nhắc giới hạn của Cloudflare với luồng lớn. |
| Redis | Không dùng ở giai đoạn đầu (queue, lease, rate limit trên PostgreSQL) | Valkey tự chạy trong Compose | Thêm khi chạy từ hai máy chủ app trở lên. |
| Ma trận thiết bị thử | Máy thật trong đội + Firebase Test Lab | AWS Device Farm, BrowserStack | G1 — chọn theo danh sách máy ở G0. |

**Nhóm C — chốt trước phát hành (G5–G6)**

| Hạng mục | Đề xuất | Phương án khác | Ghi chú |
|---|---|---|---|
| Thanh toán | StoreKit 2 / Play Billing gọi trực tiếp, server tự xác minh | RevenueCat | Trực tiếp: ít bên thứ ba thấy dữ liệu mua. RevenueCat: nhanh hơn nếu đội nhỏ (đã ghi ở §6). |
| Phân tích sản phẩm | Bộ đếm sự kiện tối thiểu, không định danh cá nhân, tự lưu trên hạ tầng riêng (hoặc PostHog tự host) | Firebase Analytics, Amplitude | App bảo mật không nên gửi hành vi người dùng cho bên thứ ba; nằm trong data map (spec §4.2). |
| Báo lỗi trên app | Sentry, lọc dữ liệu trước khi gửi, không đính kèm ảnh màn hình hay breadcrumb chứa tên tệp | Firebase Crashlytics | Kiểm tra bộ lọc bằng AC-69. |
| Email | OCI Email Delivery; sender subdomain riêng từng môi trường (`mail.duetvault.nttung.dev` production, `staging-mail.duetvault.nttung.dev` staging), SPF/DKIM selector riêng, DMARC strict `aspf=s; adkim=s` | Postmark | Không dùng chung khóa DKIM/credential gửi giữa môi trường; DMARC đích reject/sp=reject/pct=100/strict, ramp trước beta thật, không phát hành thật pct<100; staging mail mặc định không gửi/allowlist/`[STAGING]`; theo dõi tỷ lệ vào thư rác trước phát hành. DMARC `_dmarc.mail.`/`_dmarc.staging-mail.` reject/strict, DKIM d=/envelope khớp From, SPF -all; staging allowlist người duyệt/hạn/trần, cấm forward/shared, OTP tài khoản giả, tiêu đề bắt đầu [STAGING], credential phải giới hạn From/người nhận, không giới hạn được thì không gửi ra ngoài trừ quyết định rủi ro tường minh + xoay vòng ngắn + cảnh báo, fail-closed/cảnh báo/xoay selector (F7/F8); bắt buộc `_dmarc.duetvault.nttung.dev` psd=n sp=reject np=reject trước beta thật. |
| Trực sự cố và trang trạng thái | Grafana Alerting + PagerDuty; trang trạng thái trên hạ tầng tách khỏi hệ thống chính | Better Stack | Trang trạng thái phải sống khi server chính sập (R17). |
| Hỗ trợ khách hàng | Help Scout hoặc Zendesk, có quy định không bao giờ xin mật khẩu két hay khóa khôi phục | Email thường | Mẫu trả lời chuẩn cho “quên mật khẩu, mất khóa”. |
| Dịch thuật | String Catalog (iOS), tài nguyên Android; Crowdin hoặc Lokalise khi thêm ngôn ngữ | Tự quản lý tệp | MVP chỉ Việt/Anh. |

### 3.7. Staging trên VPS Oracle từ đầu G1 (ARM Ampere A1, 2 CPU, 4 GB RAM, Singapore) — G0 dùng Docker cục bộ

G0 không chờ VPS: bằng chứng là Docker Compose cục bộ toàn backend, chỉ dữ liệu giả (D9). Bố trí dưới đây là **staging trên một VPS từ đầu G1** (D10; mua VPS do Smith quyết/chi), chỉ dev/staging/beta kín dữ liệu giả/tài khoản thử, không production và không dữ liệu thật (D12). **Bố trí trên một máy** (Docker Compose, mỗi dịch vụ một container, mạng nội bộ riêng):

| Thành phần | RAM dự kiến | Ghi chú |
|---|---|---|
| Hệ điều hành + Docker | ~500 MB | Ubuntu LTS hoặc Oracle Linux; tự cập nhật bản vá bảo mật. |
| PostgreSQL 16+ | ~1–1,5 GB | `shared_buffers` ~1 GB; chỉ nghe trong mạng nội bộ Compose. |
| app (Laravel Rust) | ~100–300 MB | Gồm HTTP, WebSocket, queue worker, workflows. |
| token-broker | ~50 MB | Container và mạng riêng, chỉ app gọi được (mTLS). |
| proxy | ~100–300 MB | Tăng theo số luồng đồng thời; giới hạn bộ nhớ trong Compose. |
| relay | ~100–200 MB | Lưu tạm đẩy thẳng lên Object Storage, không ghi đĩa máy. |
| Caddy | ~50 MB | Reverse proxy, tự cấp chứng chỉ TLS; hỗ trợ trao đổi khóa lai X25519MLKEM768. |
| Dự phòng | ~1 GB | Không chạy Grafana/Prometheus trên máy này; gửi số đo ra Grafana Cloud (gói miễn phí) và lỗi ra Sentry. |

**Kiểm tra trước khi dựng:**
- **Kiến trúc CPU: ARM (Ampere A1) — đã xác nhận.** Hệ quả:
  - CI build image `linux/arm64` trên runner ARM của GitHub Actions (ví dụ `ubuntu-24.04-arm`), không build qua giả lập QEMU vì biên dịch Rust sẽ chậm nhiều lần. Phương án khác: biên dịch chéo bằng `cargo-zigbuild`.
  - Mọi image nền (PostgreSQL, Caddy, base image Rust) phải có bản arm64; kiểm tra trong CI.
  - Thư viện mật mã đã chọn (`aws-lc-rs`, `libcrux`, RustCrypto) chạy tốt trên ARM64 và có tăng tốc phần cứng cho AES/SHA; benchmark G3 đo trực tiếp trên máy này.
  - Máy dev là Mac Apple Silicon cũng là ARM64, nên image chạy giống nhau giữa máy dev và VPS.
  - Hạn mức Always Free của Ampere A1 có thể cho tới 4 CPU / 24 GB RAM (kiểm tra hạn mức hiện tại trong console). Nếu còn hạn mức, nên tăng máy lên để dư RAM cho PostgreSQL và proxy.
- **Gói Always Free:** Oracle có thể thu hồi máy Always Free nếu thấy nhàn rỗi lâu ngày. Nên nâng tài khoản lên Pay As You Go (vẫn miễn phí trong hạn mức) để tránh mất máy.
- **Ổ đĩa:** PostgreSQL và log dùng block volume riêng, có backup policy của OCI.

**Bảo mật máy:**
- Security List / NSG chỉ mở 443 (và 80 để cấp chứng chỉ). SSH chỉ qua OCI Bastion hoặc VPN riêng (ví dụ Tailscale), tắt đăng nhập mật khẩu.
- Container chạy user không phải root, hệ thống tệp chỉ đọc, giới hạn RAM/CPU từng container.
- **Token broker trên cùng máy là điểm yếu đã biết:** ai chiếm được quyền root máy thì có thể dùng khóa trong Vault. Giảm thiểu: thông tin xác thực Vault chỉ container `token-broker` đọc được, OCI Vault chỉ cho thao tác giải mã với đúng khóa đó, theo dõi OCI Audit. **Chỉ chấp nhận cho dev/staging/beta kín dữ liệu giả; trước beta thật (người dùng thật/dữ liệu thật = production) phải tách compartment + host/kernel riêng, không waiver một VPS** (spec §4.4, ADR-0009).
- Sao lưu PostgreSQL được mã hóa trước khi đẩy sang vùng khác.

**Máy này không đạt được mục tiêu của spec ở các điểm sau** (vì vậy chỉ dùng cho dev, staging và beta kín dữ liệu giả/tài khoản thử):
- Không có dự phòng: máy hỏng là toàn bộ space ngừng (spec R17, §12.1).
- RTO ≤ 4 giờ chỉ đạt nếu dựng lại máy bằng Terraform và khôi phục DB đã được diễn tập.
- Băng thông và CPU của một máy giới hạn số người xem video đồng thời; đo ở G3.

**Lộ trình mở rộng** (chốt ngưỡng chuyển bước bằng số đo ở G3):

| Bước | Khi nào | Thay đổi |
|---|---|---|
| 1 — Docker cục bộ + một máy staging | G0: Docker cục bộ dữ liệu giả. Đầu G1: staging VPS dev/staging/beta kín dữ liệu giả | Như trên; smoke staging trước kết luận S6/S10/spike server thật. |
| 2 — Tách compartment production | Trước beta thật (người dùng thật/dữ liệu thật), không waiver | Compartment riêng đầy đủ + host/kernel riêng cho production (máy riêng token-broker/proxy/relay, PostgreSQL bản sao chạy chờ hoặc OCI Database with PostgreSQL, DNS/observability/admin/CI/backup riêng); cổng phát hiện dữ liệu thật trong staging đã diễn tập. |
| 3 — Nhiều máy | Khi tải vượt ngưỡng G3 | OCI Load Balancer + WAF; từ hai máy app trở lên; thêm Redis/Valkey cho WebSocket; proxy/relay mở rộng ngang. |
| 4 — Nhiều vùng | Trước khi cam kết SLO công khai (O10) | Vùng thứ hai chạy dự phòng; diễn tập chuyển vùng. |

Mã nguồn không phụ thuộc riêng Oracle: Object Storage dùng giao diện tương thích S3, khóa đi qua một lớp `KeyService`. Nếu sau này cần chuyển sang AWS hay nơi khác thì chỉ đổi lớp hạ tầng.

---

## 4. Cấu trúc repo (monorepo)

```
/spec            spec, quyết định, bảng tham số
/core            lõi Rust (+ UniFFI), test-vectors/
/ios             ứng dụng iOS
/android         ứng dụng Android
/backend         workspace Cargo (dùng chung crate với /core):
  app/           Laravel Rust: HTTP API, WebSocket, queue, workflows
  domain/        quy tắc nghiệp vụ thuần (trạng thái space, quyền, lease) — không phụ thuộc framework
  contracts/     kiểu vé truy cập và API nội bộ
  token-broker/  proxy/  relay/
/infra           Terraform (OCI) theo môi trường, cloud-init, docker-compose
/tools           script build, sinh binding, kiểm thử tải
```

---

## 5. Kế hoạch theo giai đoạn

Giả định đội hình ở §6. Các giai đoạn có thể chồng lấn; mốc là ước lượng thô.

### Giai đoạn 0 — Chuẩn bị và G0 (≈ 2 tuần)
- Ember CTO duyệt/ghi nhận kỹ thuật các mục [Đề xuất] của spec 1.21 và quyết định CTO; Smith xác nhận chi tiền/pháp lý/phát hành; giữ O7–O13 theo hạn đã ghi (giá O11/O12 và thương hiệu thuộc Smith).
- Lập data map sơ bộ, mô hình đe dọa dạng bảng, danh sách thiết bị thử (kỹ thuật ma trận do CTO chốt; mua máy/đứng tên thuộc Smith).
- Dựng monorepo, CI và **Docker Compose cục bộ toàn backend** (PostgreSQL, app, token-broker, proxy, relay, reverse proxy; chỉ dữ liệu giả): dựng sạch từ đầu, health check xanh, migration chạy, API tối thiểu gọi được, CI xanh. **Không dựng VPS ở G0**; VPS staging hoãn tới đầu G1.
- **Đầu ra:** bằng chứng G0 để Ember CTO ký phần kỹ thuật và Smith xác nhận phần của mình (không tick/ký khi chưa có bằng chứng); backlog spike với timebox/B-S4 chờ CTO duyệt trước khi chạy.

### Giai đoạn 1 — Spike kỹ thuật, cổng G1 (≈ 6 tuần)

| Spike | Câu hỏi cần trả lời | Liên quan |
|---|---|---|
| S1 | Drive: `drive.file` vs `drive.appdata`, refresh token phía server lâu dài, range request, hạn mức dự án dưới tải | FR-11, R2, R16 |
| S2 | OneDrive App Folder qua Graph: như S1 | FR-11, R2 |
| S3 | iCloud qua CloudKit Web Services cho hướng B — đạt hay loại (O13) | FR-11 |
| S4 | Phát video 1–5 GB giải mã theo luồng + tua qua proxy trên iOS và Android | FR-09a, AC-39 |
| S5 | Chống chụp/ghi: những gì phát hiện/chặn được trên từng dòng máy; đánh giá App Review cho cách che lớp | FR-10, R3 |
| S6 | Chuyển két cục bộ iOS↔Android (Bonjour/NSD + kênh Noise), tốc độ, quyền mạng cục bộ; relay và lưu tạm | FR-02a, R14 |
| S7 | Chạy nền: upload/sao lưu lớn trên iOS/Android | FR-13, §12 |
| S8 | Lõi Rust qua UniFFI: kích thước binary, thời gian build, debug, gọi từ trình phát | §14.1 |
| S9 | So sánh nhanh Flutter + Rust vs native + Rust trên S4/S5 | §1 tài liệu này |
| S10 | Lease + sai lệch đồng hồ cho chế độ Cùng online (O8) | FR-08 |
| S11 | **Laravel Rust (beta):** dựng thử luồng OTP + passkey + chữ ký thiết bị, một workflow xóa nền có ngủ dài và deploy giữa chừng, queue driver database dưới tải, WebSocket; đọc mã phần auth/session/mã hóa; đánh giá tần suất breaking change và độ phản hồi của dự án | §3.4, §7 |

- Đầu G1: **staging trên VPS + smoke test đạt trước khi kết luận S6, S10 hoặc spike server thật nào** (mua VPS Smith quyết/chi; một VPS chỉ staging dữ liệu giả). ADR B-S2 (định dạng/thuật toán ký vé, khóa thiết bị/PoP, replay cache, kho nguyên tử toàn cục hay vé gắn instance/vùng chọn bằng số đo S10), ma trận reauth đầy đủ trên enum đóng H7 và kiểm thử tương thích TLS provider/thiết bị chốt ở G1.
- **Đầu ra:** báo cáo G1 theo từng provider và cặp nền tảng; **khóa stack** (native hay Flutter; Laravel Rust hay đường lùi Axum); chốt kiểm chứng O8, kết luận O13, và O7 nếu đủ dữ liệu.

**Bảng truy vết FR → mốc** (đủ 18 FR; mốc M1–M4 ở Giai đoạn 3, spike/giai đoạn ghi thêm nơi FR được kiểm chứng sớm):

| FR | Mốc chính | Kiểm chứng sớm/liên quan |
|---|---|---|
| FR-01 Tạo tài khoản và két | M1 | S11 (OTP/passkey) |
| FR-02 Mở két, đổi thiết bị | M1 | S11; thêm thiết bị chỉ máy chính/khôi phục |
| FR-02a Máy chính, chuyển két | M4 | S6 (cục bộ/relay/lưu tạm/promote) |
| FR-02b Đổi email | M3 | AC-46/AC-47; xác minh khóa khôi phục G2 |
| FR-03 Nhập và xuất két | M1 | S4/S7 |
| FR-04 Tạo space | M2 | Chỉ máy chính; quota 5 GiB |
| FR-05 Mời và cấp khóa | M2 | Chờ xác nhận 72 giờ, tự rút pending |
| FR-06 Ma trận quyền | M2–M3 | Nhật ký từ `joined_at`, trần phụ thành viên |
| FR-07 Thêm nội dung và tối ưu | M2 | S4 |
| FR-08 Ba chế độ truy cập | M2 | S10 (lease/vé) |
| FR-09 Mất mạng, thu hồi | M2 | S10; độ trễ thu hồi AC-37 |
| FR-09a Bộ đệm space | M2 | S4; buffer 2 GiB |
| FR-10 Chống chụp và sự kiện | M3 | S5 |
| FR-11 Lưu trữ và kết nối cloud | M2 | S1–S3 (O13) |
| FR-12 Fallback và phục hồi | M3 | Đối soát/di chuyển quota |
| FR-13 Sao lưu két | M1 | S7; sàn miền lỗi/pin/purge |
| FR-14 Xóa và khôi phục | M3 | Recovery/DeletePending 30 ngày |
| FR-15 Chuyển chủ và xóa tài khoản | M3 | Đóng tài khoản/cách ly email/suất |

### Giai đoạn 2 — Thiết kế mật mã, cổng G2 (≈ 6 tuần, chạy song song cuối GĐ1)
- Viết đặc tả định dạng: tệp, manifest, sao lưu, gói chuyển két, bọc khóa, ghép cặp, khóa bộ đệm do server cấp, xác minh khóa khôi phục cho đổi email. ADR-0006 giữ Đề xuất tới thẩm định G2 (Ed25519 manifest/gói là đề xuất, không khóa crypto sớm); B-S1/B-S3 và mức TLS tối thiểu thẩm định ở G2.
- Chọn thư viện streaming AEAD có seek và thư viện ML-KEM/HPKE lai; sinh vector kiểm thử.
- Viết cây khóa, quy tắc đổi epoch, đệm kích thước, gỡ GPS theo spec §4.3a.
- Mô hình kiểm chứng hình thức (Tamarin/ProVerif) cho ghép cặp, cấp khóa space, đổi epoch; dựng fuzz cho trình đọc định dạng.
- **Thẩm định mật mã độc lập lần 1** trên thiết kế (không đợi code xong).
- **Đầu ra:** đặc tả định dạng v1 được duyệt; vector kiểm thử trong repo.

### Giai đoạn 3 — Xây dựng MVP theo mốc (≈ 20–24 tuần)

| Mốc | Phạm vi | AC chính |
|---|---|---|
| M1 — Nền tảng (≈ 6 tuần) | Tài khoản, OTP, passkey, thiết bị + phiên ký khóa thiết bị, két cục bộ (nhập/xem/xuất), CSDL két mã hóa, sao lưu thẳng lên cloud + khôi phục, đổi mật khẩu bằng sinh trắc học, xác thực lại cho thao tác nhạy cảm | AC-01…03, 25, 26, 51, 56, 59, 69 |
| M2 — Space lõi (≈ 6 tuần) | Kết nối cloud qua token broker, proxy, tạo space, lời mời + xác minh khóa, ma trận quyền, manifest, tải lên hai pha, ba chế độ truy cập + lease, bộ đệm, đối soát | AC-04…07, 12, 13, 19, 21, 22, 36, 37, 39, 43…45, 52, 53, 63, 65, 67, 68 |
| M3 — Bảo vệ và vòng đời (≈ 6 tuần) | Chống chụp, watermark, tạm khóa, xóa/khôi phục 24 giờ, rời space, chuyển chủ, xóa tài khoản + xóa nền, đổi email, thông báo/nhật ký, trạng thái và thứ tự ưu tiên | AC-08…11, 14…17, 20, 23, 27, 38, 40…42, 46…50, 57, 60…62, 64, 66 |
| M4 — Chuyển két, thanh toán, hoàn thiện (≈ 4–6 tuần) | Chuyển két cục bộ/relay/lưu tạm, máy chính, IAP + xác minh server, quota/downgrade, i18n Việt/Anh, trợ năng, buộc cập nhật, trang trạng thái | AC-18, 24, 28…35, 54, 55, 58 |

Mỗi mốc kết thúc bằng bản TestFlight/Play Internal, demo, và kiểm thử AC của mốc đó.

### Giai đoạn 4 — Benchmark G3 (≈ 3 tuần, bắt đầu từ M2)
- Đo trên máy tầm trung đại diện: mở két, lưới ảnh, khung hình đầu, tua, pin/nhiệt/RAM, chuyển két, độ trễ proxy theo vùng.
- Chốt O9; đo P50/P95, đặt SLO và kiểm chứng đạt mục tiêu đã chốt O10 (RPO ≤ 15 phút, RTO ≤ 4 giờ — không chốt lại/hoãn sao lưu WAL ở G3); chốt kích thước phần mã hóa, tham số Argon2id; dự toán chi phí băng thông proxy/relay.

### Giai đoạn 5 — Kiểm thử G4 và kiểm toán G5 (≈ 8–10 tuần, chồng lấn)
- G4: toàn bộ AC-01…AC-69, kiểm thử tải, tiêm lỗi, nâng cấp từ bản cũ, diễn tập khôi phục DB. Kiểm thử âm F1–F11 cụ thể theo gates/spec §19 (gồm slow-stream in-flight, race actor thiết bị/tài khoản/phiên, bằng chứng fork cặp ký, VMK/khóa bọc áp F3, relay kid cũ).
- G5: kiểm toán độc lập app iOS/Android, backend, token broker, mật mã (lần 2 trên code), chuỗi cung ứng; sửa và kiểm tra lại lỗi nghiêm trọng/cao.

### Giai đoạn 6 — Phát hành G6 (≈ 4 tuần)
- Chốt O11, O12 (giá/gói), chính sách riêng tư, điều khoản, tư vấn pháp lý (R15), cơ chế chặn/báo cáo.
- Beta kín dữ liệu giả (staging) → trước beta thật tách production compartment + host/kernel riêng, không waiver một VPS, cổng dữ liệu thật trong staging đã diễn tập → phát hành theo tỷ lệ (staged rollout), theo dõi SLO, sẵn sàng playbook sự cố. Tra cứu/đăng ký thương hiệu DuetVault và quyết định domain production thuộc Smith/pháp lý trước phát hành.

**Tổng ước lượng thô:** khoảng **9–12 tháng** từ G0 đến phát hành công khai với đội hình ở §6. Rủi ro kéo dài lớn nhất: kết quả G1 về provider (R2/R16), App Review cho chống chụp (R3), và số vòng sửa sau kiểm toán G5.

---

## 6. Đội hình đề xuất

| Vai trò | Số người | Ghi chú |
|---|---|---|
| Kỹ sư iOS | 2 | Một người mạnh AVFoundation/bảo mật |
| Kỹ sư Android | 2 | Một người mạnh Media3/Keystore |
| Kỹ sư lõi Rust / mật mã ứng dụng | 1–2 | Làm lõi, UniFFI, vector kiểm thử |
| Kỹ sư backend Rust | 2–3 | Một người phụ trách app Laravel Rust (nghiệp vụ, quyền, workflow, thanh toán, thông báo); một người phụ trách token broker/proxy/relay/hạ tầng; dùng chung kiến thức và code với kỹ sư lõi Rust. Kinh nghiệm Laravel PHP giúp làm quen nhanh vì framework giữ cùng quy ước. |
| QA / tự động hóa | 1–2 | Ma trận thiết bị, AC, tiêm lỗi |
| Thiết kế sản phẩm (UX/UI) | 1 | Luồng xác minh khóa, cảnh báo, trạng thái |
| Smith (chủ sản phẩm) | 1 | Chi tiền, pháp lý/thương hiệu, phát hành cho người dùng thật, giá O11/O12; không duyệt thay kỹ thuật |
| Ember CTO / Tech Lead | 1 | Quyết định kỹ thuật/chính sách sản phẩm mặc định, duyệt timebox/rubric/B-S4 spike, ký phần kỹ thuật các cổng; Security Reviewer có quyền chặn phần bảo mật |
| Chuyên gia bảo mật | bán thời gian + bên kiểm toán ngoài | G2, G5 |

Đội nhỏ hơn thì ưu tiên: giữ lõi Rust + native, giảm phạm vi M4 (thanh toán có thể dùng dịch vụ trung gian, chuyển két chỉ relay trước), chấp nhận lịch dài hơn — không cắt G2/G5.

---

## 7. Rủi ro của kế hoạch và cách giảm

| Rủi ro | Tác động | Giảm thiểu |
|---|---|---|
| Không tìm được thư viện streaming AEAD có seek, đã review, chạy tốt trên lõi Rust | Chậm G2 | Đánh giá sớm từ tuần đầu GĐ1; phương án Tink qua binding |
| Provider không đạt hướng B hoặc hạn mức thấp | Mất provider, chậm M2 | S1–S3 sớm; cloud ứng dụng trả phí làm đường lui (spec G6); xin tăng hạn mức sớm |
| App Review từ chối cách che lớp chụp màn hình | Giảm mức bảo vệ iOS | Chỉ dùng API công khai làm mặc định; cách che lớp là tùy chọn sau khi được duyệt |
| Chi phí băng thông proxy/relay vượt dự toán | Áp lực tài chính | Bộ đệm, gói ảnh thu nhỏ, đo ở G3, cờ tính năng theo vùng, so sánh nhà cung cấp hạ tầng |
| Lõi Rust làm chậm đội mobile (build, debug) | Giảm tốc M1–M2 | S8 đo sớm; ranh giới API lõi hẹp và ổn định; build lõi có cache trong CI |
| Laravel Rust đang **beta 0.x**, có thể đổi API giữa các bản; cộng đồng và thư viện bên thứ ba còn ít | Phải sửa code khi nâng cấp; thiếu sẵn passkey, push, IAP | S11 ở G1 quyết định dùng hay không; ghim phiên bản; nâng cấp có chủ đích theo hướng dẫn upgrade; logic nghiệp vụ ở crate `domain` không phụ thuộc framework; đường lùi Axum + sqlx (§3.4) |
| Framework mới chưa qua nhiều kiểm toán bảo mật (auth, session, mã hóa) | Lỗ hổng ở tầng framework | App di động dùng phiên ký khóa thiết bị thay cho cookie; đưa phần framework đang dùng vào phạm vi kiểm toán G5; theo dõi thông báo bảo mật của dự án |
| Thời gian biên dịch Rust làm chậm vòng phát triển backend | Giảm tốc độ đội | Chia crate nhỏ, cache build trong CI (sccache), dùng `laravel dev` tự rebuild khi sửa |
| Số liệu hiệu năng của framework do nhà phát triển công bố | Kỳ vọng sai về chi phí hạ tầng | Tự đo ở G3 trên tải giống thật |
| Thư viện hậu lượng tử (ML-KEM, ML-DSA, HPKE lai) còn mới, khác nhau giữa các nền tảng | Chậm G2, lệch định dạng | Mọi mật mã hậu lượng tử chạy trong lõi Rust dùng chung, không phụ thuộc hệ điều hành; luôn dùng dạng lai; vector kiểm thử chéo; chữ ký lai để ngỏ đến khi thư viện đạt yêu cầu |
| Staging chạy trên một VPS 2 CPU / 4 GB từ đầu G1 | Máy hỏng là ngừng staging; thiếu tài nguyên khi xem video đồng thời; token broker chung máy với app | G0 dùng Docker cục bộ; một VPS chỉ dev/staging/beta kín dữ liệu giả, sao lưu DB liên tục sang vùng khác và diễn tập khôi phục, giới hạn tài nguyên từng container; trước beta thật tách production compartment + host/kernel riêng, không waiver một VPS (ADR-0009) |
| Sổ đầy chạm cap thật | Làn khẩn cấp 5% đã thực thi ở hai operation ledger domain nhưng chạm `cap` thật vẫn chặn mọi ghi; chưa checkpoint/compaction/archival/nối production | Hoàn thiện checkpoint/compaction/archival, hạn mức phụ, trần byte, fail-mode nhật ký bảo mật, tombstone HMAC và kiểm chứng trước nối production |
| Mức TLS tối thiểu chưa chốt | Chọn sai gây không tương thích provider/thiết bị hoặc yếu hơn cần thiết | Câu TLS thống nhất spec §4.3a/§4.4, plan §3.1, ADR-0006, threat TM-008; chốt kèm tương thích G1 + thẩm định G2, trong lúc chờ không dưới TLS 1.2 |
| Phát hiện lỗi thiết kế mật mã muộn | Viết lại định dạng | Thẩm định thiết kế ở G2 trước khi code nhiều; định dạng có số phiên bản ngay từ đầu |

---

## 8. Việc cần làm ngay (2 tuần đầu)

1. Ember CTO ghi nhận kỹ thuật spec 1.21, kế hoạch 1.20 và quyết định CTO; Smith xác nhận chi tiền/pháp lý/phát hành (G0 không ký khi chưa có bằng chứng Docker cục bộ).
2. Tuyển/xác nhận kỹ sư lõi Rust và kỹ sư backend Rust; ADR B-S2 chốt định dạng vé/PoP ở G1 (chưa khóa Ed25519 vé/P-256 thiết bị).
3. Tạo dự án OAuth thử trên Google Cloud và Microsoft Entra; tài khoản Apple Developer, Play Console — người đứng tên/chi phí thuộc Smith.
4. Dựng monorepo + CI + Docker Compose cục bộ toàn backend dữ liệu giả; chốt nhóm A ở §3.6 theo thẩm quyền CTO. VPS staging mua/dựng đầu G1 (Smith chi), không phải việc G0.
5. CTO duyệt timebox + kiểm thử âm B-S4/rubric trước khi chạy spike; bắt đầu S1, S4, S8 và S11 song song khi đủ thiết bị/tài khoản thử.
6. Liên hệ đơn vị kiểm toán mật mã để đặt lịch thẩm định thiết kế ở G2 (chi phí Smith quyết).

## 9. Lịch sử thay đổi

| Phiên bản | Ngày | Nội dung |
|---|---|---|
| 1.0 | 12/12/2026 | Bản đầu: backend Go 5 dịch vụ. |
| 1.1 | 12/12/2026 | Backend đổi sang **Laravel** (nghiệp vụ, quyền, hàng đợi, Reverb) + **Rust** (token broker, proxy, relay, storage-ops); thêm ranh giới vé truy cập/mTLS, cập nhật repo, đội hình, rủi ro. |
| 1.2 | 12/12/2026 | Backend dùng framework **Laravel Rust** (beta) cho app nghiệp vụ; `token-broker`, `proxy`, `relay` là binary Rust riêng cùng workspace; hàng đợi driver PostgreSQL + Workflows cho tác vụ nhiều ngày; thêm spike S11, đường lùi Axum + sqlx, rủi ro framework beta; bỏ `storage-ops` (gộp vào workflow + `token-broker`). |
| 1.3 | 12/12/2026 | Theo spec 1.16: thư viện cho HPKE lai X25519 + ML-KEM-768, Noise trộn ML-KEM, TLS 1.3 lai, chữ ký lai để ngỏ, đệm Padmé, bảo vệ khóa trong bộ nhớ, fuzz và kiểm chứng hình thức; thêm việc vào G2; phân AC-65…AC-69 vào M1–M3; thêm rủi ro thư viện hậu lượng tử. |
| 1.4 | 12/12/2026 | Thêm §3.6: các lựa chọn công nghệ còn lại chia ba nhóm theo thời điểm chốt (G0; spike G1–G3; trước phát hành), mỗi mục có đề xuất mặc định và phương án khác. |
| 1.5 | 12/12/2026 | Hạ tầng đổi từ AWS sang **Oracle Cloud, vùng Singapore**; giai đoạn đầu một VPS 2 CPU / 4 GB chạy Docker Compose (§3.7): phân bổ RAM, bảo mật máy, giới hạn so với spec, lộ trình mở rộng 4 bước; OCI Vault, Object Storage, Email Delivery thay KMS, S3, SES; bỏ Redis ở giai đoạn đầu; sao lưu DB sang vùng khác; thêm rủi ro chạy một máy. |
| 1.6 | 12/12/2026 | Xác nhận VPS là ARM (Ampere A1): CI build image `linux/arm64` trên runner ARM, kiểm tra image nền arm64, gợi ý tăng máy trong hạn mức Always Free nếu còn. |
| 1.7 | 20/12/2026 | Đồng bộ quyết định CTO và spec 1.18: tên DuetVault, Docker cục bộ G0/VPS staging đầu G1, D12 compartment không waiver beta thật, domain/cookie/RP ID/sender, vé ≤90 giây một lần dùng + PoP/fence/byte hậu-thu-hồi thay diễn đạt cũ về thời hạn vé, Ed25519 tách ba chỗ, câu TLS chưa chốt thống nhất, bảng truy vết FR→mốc đủ 18 FR, thẩm quyền CTO/Smith, cảnh báo code chưa hỗ trợ làn khẩn cấp sổ. |
| 1.8 | 20/12/2026 | Đồng bộ H1–H8 và spec 1.19: byte hậu-thu-hồi/tiêu thụ vé nguyên tử/tuyến tính hóa phá hủy, cựu thành viên bảng quy tắc đóng, nghi lộ fail-closed, neo sequence, enum nhạy cảm đóng, DMARC đích/ramp + staging mail allowlist. Không khóa crypto trước G2, không tick/ký gate. |
| 1.9 | 20/12/2026 | Sửa BLOCK cuối H1–H8/B1–B6, BLOCK Security F1–F11 và spec 1.20: cấp vé/lease tuyến tính hóa, commit state/fence/orphan, DEK đã mở, neo/fork, cựu thành viên thủ công/dispatch, enum interim/grant hash, DMARC từng subdomain gửi + staging mail siết, ràng buộc vé/bound byte/vật liệu vận hành. Không khóa crypto trước G2, không tick/ký gate. |
| 1.10 | 22/12/2026 | Đồng bộ trạng thái code cuối 22/12/2026 theo spec 1.21: main `ded252e`, AC 25/24/20/0, merge ngoại lệ không-Dot-review, recovery limit/recipients/rate-limit/registry 34/relay cap/atomic grant ledger tầng app; CI chưa chạy do bypass, mobile/DB chưa thật, residual G1/G2. Không tick gate/khóa crypto. |
| 1.11 | 23/12/2026 | Đồng bộ trạng thái code 23/12/2026 theo spec 1.21: main `4007f67` đã push, AC 25/24/20/0, fixture PG17 disposable áp thật `0000–0022` fresh + reconnect 0 pending, `0023` nháp chưa áp PG17, schema `0020–0023` append-after-grants, registry 36; fix P0 Docker/P1 `dev.sh`/planner/closure-audit purge/CI PG17 vào main chờ Dot cross-review; app chưa nối DB, executor production chưa có, residual G1/G2. Không tick gate, G0 chưa ký, không khóa crypto. |
| 1.12 | 23/12/2026 | Đồng bộ docs theo mốc code `8cdd08e` (23/12/2026, trước commit đồng bộ docs này): AC 25/24/20/0, fixture PG17 disposable bằng chứng vẫn `0000–0022` fresh + reconnect 0 pending, schema `0023–0028` nháp chưa áp PG17 thật (`0025–0027` là slice ALTER, `0028` audit-only), schema `0020–0028` append-after-grants, registry 36; PR #17 đã merge (`6f96c50`; chỉ ghi nhận đã merge, không suy ra kết quả CI/thiết bị); Dependabot #8 đang HOLD và #18 (Gradle) chưa có verdict tính đến 23/12/2026; chờ Dot cross-review; app chưa nối DB, executor production chưa có, residual G1/G2. Không tick gate, G0 chưa ký, không khóa crypto. |
| 1.13 | 23/12/2026 | Ghi tin Dot PR #19 vào trạng thái: lượt PG17 thật dừng sạch ở preflight `0025` — 55/64 constraint records lệch derivation (47 CHECK `conkey`, 8 FK `conindid`, 3 CHECK expression khác), `0025–0028` chưa áp/chưa proven, bằng chứng thật vẫn `0000–0022`, AC 25/24/20/0; phần kế Ember sửa preflight `0025` derivation, chờ cross-review. Không tick gate, G0 chưa ký, không khóa crypto. |
| 1.14 | 24/12/2026 | Đồng bộ docs theo mốc code `d1a95d7` đã push (trước commit đồng bộ docs này): AC 25/24/20/0, PG17 thật Dot áp `0000–0024`, ledger 24 (PR #19 fixture merge `4c7c2a5`), schema `0025–0032` nháp CHƯA proven trên PG17 thật chờ Dot chạy lại + cross-review, schema `0020–0032` append-after-grants, registry 36. Finding Dot đã sửa phía code/checker, chưa đóng tới khi Dot chạy lại PG17 thật + cross-review: preflight `0025–0027` derivation (`99beda7`+`50ab084`), BLOCK `0024` COMMIT genesis→slice `0029`, account-lock validator→`0030`, fixture publication admin disposable (`afb125d`/`489836b`), legacy pending provenance domain `45af141` (không slice SQL), recovery-revoke→`0031` (`d1a95d7`), trục thao tác cuối + begin đầu tiên→`0032` (nháp local, chưa push); schema `0025–0032` là nháp CHƯA proven trên PG17 thật, chờ Dot chạy lại + cross-review. PR #17 đã merge (`6f96c50`; chỉ ghi nhận đã merge, không suy ra kết quả CI/thiết bị); Dependabot #8 đang HOLD và #18 (Gradle) chưa có verdict; app chưa nối DB, executor production chưa có, residual G1/G2. Không tick gate, G0 chưa ký, không khóa crypto. |
| 1.15 | 24/12/2026 | Đồng bộ docs theo mốc code `51ebecd` đã push (trước commit đồng bộ docs này), AC 25/24/20/0; PG17 thật Dot áp `0000–0024`, ledger 24 (PR #19 fixture merge `4c7c2a5`); schema `0025–0032` đã push nhưng CHƯA proven trên PG17 thật, chờ Dot chạy lại + cross-review, finding Dot chưa đóng. Finding Dot đã sửa phía code/checker, chưa đóng tới khi Dot chạy lại PG17 thật + cross-review: preflight `0025–0027` derivation (`99beda7`+`50ab084`), BLOCK `0024` COMMIT genesis→slice `0029`, account-lock validator→`0030`, fixture publication admin disposable (`afb125d`/`489836b`), legacy pending provenance domain `45af141` (không slice SQL), recovery-revoke→`0031`, trục thao tác cuối + begin đầu tiên→`0032` đã push (`567844a`…`f9c4d69`, checker 6427/2642); schema `0025–0032` đã push nhưng CHƯA proven trên PG17 thật, chờ Dot chạy lại + cross-review. Schema `0020–0032` append-after-grants, registry 36 mã công khai. Adapter bundle fake/in-memory (`b1b8252`, `610502b`, `16e1be9`, `a9c9800`), sổ tham chiếu chống A-B-A (`e281894`), endpoint fake bind scope lỗi generic (`7a49c31`), đối chiếu device/session scope (`85b5e23`, `4ad236a`), session revocation registry fake cùng Mutex/swap in-memory tới mốc `51ebecd`, workspace 2.873 test. Toàn bộ fake/in-memory: app chưa nối DB, chưa HTTP thật, executor production chưa có, crypto chưa khóa, G0 chưa ký, không tick gate. PR #17 đã merge (`6f96c50`; chỉ ghi nhận đã merge, không suy ra CI xanh/kết quả thiết bị); Dependabot #8 đang HOLD và #18 (Gradle) chưa có verdict; fix P0 Docker/P1 `dev.sh`/planner/closure-audit purge/CI PG17 đã vào main, chờ Dot cross-review; residual G1/G2 còn nguyên. |
| 1.16 | 24/12/2026 | Đồng bộ docs theo Mốc code `542f2c6` đã push (trước commit đồng bộ docs này), AC 25/24/20/0; PG17 thật Dot áp `0000–0024`, ledger 24 (PR #19 fixture merge `4c7c2a5`); schema `0025–0032` đã push nhưng CHƯA proven trên PG17 thật, chờ Dot chạy lại + cross-review, finding Dot chưa đóng. Finding Dot đã sửa phía code/checker, chưa đóng tới khi Dot chạy lại PG17 thật + cross-review: preflight `0025–0027` derivation (`99beda7`+`50ab084`, bổ sung conkey first-reference + simple CASE searched theo quan sát PG17 thật `c170fc2` — sửa theo quan sát không phải đã áp/proven), BLOCK `0024` COMMIT genesis→slice `0029`, account-lock validator→`0030`, fixture publication admin disposable (`afb125d`/`489836b`), legacy pending provenance domain `45af141` (không slice SQL), recovery-revoke→`0031`, trục thao tác cuối + begin đầu tiên→`0032` (`567844a`…`f9c4d69`, checker 6427/2642 đo lại 24/12/2026). Schema `0020–0032` append-after-grants, registry 36 mã công khai. Adapter/endpoint fake/in-memory: grant/evidence/token bind phiên presenter fail-closed generic (`cfd1521`, `02a9c63`, `aa10d9e`, `e0b6b80`, `155bbe4`), endpoint chuyển két mười thao tác presenter một `public_code` generic (`970eef8`…`c4ce8a7`), sổ grant nguyên tử thêm trục phiên presenter + nối revoke/enroll phê duyệt hai pha mô phỏng CAS (`b373971`, `053e796`, `6c1e8d6`; không phải transaction DB), kho dev bind phiên bảy thao tác (`59dd569`) hợp nhất một `SessionLedger` dùng chung bundle+kho dev (`52080ec`; chỉ chung khi inject cùng handle, register qua kho dev không kiểm `Revoked`), facade login fake qua bundle kiểm `Revoked`, register một sổ rồi mới mint scope (`ed4bc6a`; không tự xác thực, chưa policy TTL phiên), logout presenter bind bộ ba generic/idempotent (`96e450d`), rate-limit phát hành OTP fake ba trục email/thiết bị/IP nối issuance, exact-retry bypass limiter, generic `otp.not_available` (`4f26a78`…`542f2c6`; chưa mail/mã/HMAC/lookup/genesis, chạm trần không phải lockout), workspace 3.003 test. Toàn bộ fake/in-memory một tiến trình/Mutex, mất khi restart: app chưa nối DB, chưa HTTP/DTO/credential/token/cookie thật, executor production chưa có, crypto chưa khóa, G0 chưa ký, không tick gate. PR #17 đã merge (`6f96c50`; chỉ ghi nhận đã merge, không suy ra CI xanh/kết quả thiết bị); Dependabot #8 đang HOLD và #18 (Gradle) chưa có verdict; fix P0 Docker/P1 `dev.sh`/planner/closure-audit purge/CI PG17 đã vào main, chờ Dot cross-review; residual G1/G2 còn nguyên. |
| 1.17 | 24/12/2026 | Đồng bộ docs genesis/session/OTP theo mốc code `2254616` đã push (trước commit đồng bộ docs này), AC 25/24/20/0 không đổi, không tick gate, G0 chưa ký. Mới từ 1.16: retention sổ phiên prune hết hạn kèm register chống brick fail-closed (`e3aaf46`…`1b162e8`; residual tombstone/đồng hồ lùi/chưa hết brick tuyệt đối), facade genesis fake hai store prepare/commit chỉ `plan_account_creation` mint phía app (`c2fad5c`, `bb06282`), sealed wrapper ledger-from-plan bind account+operation (`088482e`), exact-retry genesis ack bind ceremony hai phía (`7fb4605`, `8896a7d`), bundle bind operation không ack transplant khác operation (`2254616`); workspace 3.034 test đo lại 24/12/2026. OTP rate-limit không có tiến bộ mới từ 1.16 (chỉ bỏ `/genesis` khỏi danh sách chưa-có vì facade fake đã có). Toàn bộ fake/in-memory một tiến trình/Mutex, mất khi restart, app chưa nối DB/HTTP thật, BLOCK expose HTTP genesis vẫn nguyên, nguyên tử chỉ ở hai store, không duy nhất toàn cục email/thiết bị/operation. PG17 thật vẫn `0000–0024` ledger 24, schema `0025–0032` chưa proven, finding Dot chưa đóng; PR #17/Dependabot #8 HOLD/#18/Docker PASS mức báo cáo giữ nguyên. |
| 1.18 | 24/12/2026 | Đồng bộ docs rate-limit genesis/login theo mốc code `f57d2c7` đã push (trước commit đồng bộ docs này), AC 25/24/20/0 không đổi, không tick gate, G0 chưa ký. Mới từ 1.17: rate-limit genesis fake hai trục thiết bị/IP ≤5/≤20 mỗi giờ, cửa sổ trượt nửa mở, không trục email/toàn cục (khóa-nạn-nhân/tự DoS), đứng trước facade, admission đầu tiên, tiêu hao không hoàn/không reset, exact-retry bypass, generic `account.creation_not_available` (`0ab6dc4`); component rate-limit login attempt fake hai trục thiết bị/IP ≤20/≤60 mỗi giờ, không trục email/tài khoản (khóa-nạn-nhân/oracle liệt kê), không đếm OTP/khóa khôi phục, generic `auth.not_available`, không hoàn/không reset/không bypass, CHƯA nối dây, không nối facade login (`f57d2c7`); chạm trần không phải lockout ở cả hai limiter; workspace 3.084 test đo lại 24/12/2026. Toàn bộ fake/in-memory một tiến trình/Mutex, mất khi restart, app chưa nối DB/HTTP thật, BLOCK expose HTTP genesis/login vẫn nguyên tới khi có xác thực thật + persistence/đa tiến trình/suy digest-proxy/chống lạm dụng tầng HTTP; thêm mật khẩu phía server phải chốt lại ngân sách theo đích trước khi mở. PG17 thật vẫn `0000–0024` ledger 24, schema `0025–0032` chưa proven, finding Dot chưa đóng; PR #17/Dependabot #8 HOLD/#18/Docker PASS mức báo cáo giữ nguyên. |
| 1.19 | 24/12/2026 | Đồng bộ docs grandfather/worker theo mốc code `bd88e66` đã push (trước commit đồng bộ docs này), AC 25/24/20/0 không đổi, không tick gate, G0 chưa ký, crypto chưa khóa. Grandfather fail-closed (`fd2893c`/`8830056`): không API backfill mọi biến thể, exact-retry không ack, slot pending không chữa đầu sổ cũ, tài khoản grandfather nếu tồn tại kẹt cả revoke; residual CÒN MỞ tới G1, quần thể >0 là quyết định Smith + slice provenance riêng, không tuyên bố quần thể thật = 0. Preflight G1 (`875ad97`..`f67c27d`): `GRANDFATHER_PREFLIGHT_COUNT_SQL` read-only một SELECT hai count (enroll non-legacy-provable + backup_restore, cross-axis NULL, reauth backup bắt buộc `recovery_key` — cấm `IS NULL` chung hai nhánh) + evaluator fail-closed chỉ (0,0) qua + hợp đồng executor (prefix gồm 0032, pinned session dưới advisory lock, trước traffic enroll/backup-promote thật đầu tiên, >0 dừng không backfill/repair/baseline); CHƯA chạy PG17 thật/quần thể thật, chưa executor thật, residual còn mở, preflight = 0 không chứng minh mọi đầu sổ load được. Worker sessionless fake/in-memory: confirm relay cleanup hai khẳng định tươi riêng (`bb5126f`/`313ffce`), observe/fail/invalidate assertion worker riêng không hoán đổi compile-time (`0f8f01c`/`bd88e66`); actor snapshot đúng `None`, cửa sổ 900s, sàn `observed_at >= last_event_at`, generic `vault.transfer_not_available`, exact-retry cần assertion tươi; không phải auth worker thật, không suy ra HTTP/router. Residual worker: BLOCK sub-scope chưa đóng (auth worker/scheduler thật G1, xác minh xoá relay vật lý thật, effectuate sessionless), mint assertion là kỷ luật call-site, caller gọi thẳng domain vẫn qua, fail cause là khai báo worker không phải bằng chứng độc lập, invalidate dựa snapshot server-asserted, CAS/audit/outbox là nghĩa vụ caller, NoChange/AlreadyApplied nội bộ cấm expose HTTP, timing/rate-limit worker chưa xử lý. Workspace 3.126 test đo lại 24/12/2026. Toàn bộ fake/in-memory một tiến trình/Mutex, mất khi restart, app chưa nối DB/HTTP thật, BLOCK expose HTTP genesis/login vẫn nguyên, rate-limit login attempt CHƯA nối dây. PG17 thật vẫn `0000–0024` ledger 24, schema `0025–0032` chưa proven chờ Dot chạy lại + cross-review, finding Dot chưa đóng; Docker PASS mức báo cáo chưa đóng D9; PR #17/Dependabot #8 HOLD/#18 giữ nguyên. |
| 1.20 | 24/12/2026 | Đồng bộ docs effectuate/composite theo mốc code `f26a96f` đã push (trước commit đồng bộ docs này), AC 25/24/20/0 không đổi, không tick gate, G0 chưa ký, crypto chưa khóa. Endpoint chuyển két mười một thao tác đơn presenter (`970eef8`…`c4ce8a7`, effectuate `c33a2f4`/`814a942`) + một composite presenter generic (`de5dede`/`f26a96f`): `effectuate_promotion` chỉ presenter máy đích phiên sống trong critical section, binding suy scope, không tham số binding/`Option`/policy, token tiêu hao cùng transaction promote/complete, cấm giữ qua request, exact-retry `AlreadyApplied` không token; đường effectuate sessionless cho scheduler cố ý không tồn tại theo thiết kế (dummy binding = brick; scheduler chỉ observe/expire + fail/invalidate/cleanup), đóng bằng quyết định, không phải việc thiếu, bỏ khỏi BLOCK worker (còn auth worker/scheduler thật G1 + xác minh xoá relay vật lý thật). Composite fake `effectuate_promote_complete` một-lần-gọi presenter đích, staged+prepared, một commit point, generic `vault.transfer_not_available`, abort giữ hai aggregate + ba operation id không cháy, exact-retry không ack partial/không heal, outcome không token/`AlreadyApplied`. Chặn overclaim: fake/in-memory một tiến trình/Mutex mất khi restart, composite thật G1 chưa có (PG CAS hai hàng/audit/outbox/ledger/ack mất-response), presenter nguồn + actor `None` chưa expose còn BLOCK, endpoint đơn/token qua request chưa type chặn (caller gọi thẳng domain/endpoint đơn, kỷ luật transaction), composite là đường wiring mới, thu hẹp endpoint đơn là follow-up, exact-retry không ack hai tầng, effects đúng một lần/mint scope kỷ luật call-site, snapshot server-asserted, panic/OOM mutex poison fail-closed không crash-atomicity, timing chưa xử lý, tripwire `compile_fail` chỉ arity 3–6 đúng tên; không suy HTTP/router/DB thật. Residual 1.19 còn nguyên: grandfather/preflight còn mở G1, PG17 proven `0000–0024`, `0025–0032` chưa proven chờ Dot, Docker PASS mức báo cáo chưa đóng D9, Dependabot #8 HOLD/#18 chưa verdict, BLOCK expose HTTP genesis/login. Workspace 3.160 test đo lại `cargo test --workspace` 0 failed. |
