# Kế hoạch triển khai và lựa chọn công nghệ — Két riêng tư & Space chia sẻ

**Phiên bản:** 1.6 — 12/12/2026 (VPS Oracle là máy ARM Ampere A1)  
**Dựa trên:** `spec-ung-dung-ket-anh-video.md` bản 1.16  
**Trạng thái:** Đề xuất để duyệt. Mọi mốc thời gian là **ước lượng thô** để lập kế hoạch nguồn lực, không phải cam kết phát hành (spec §1, R10). Các lựa chọn công nghệ đánh dấu *[Chốt ở G1]* hoặc *[Chốt ở G2]* chỉ được khóa sau khi spike/thẩm định chứng minh.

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
| Hạ tầng | **Oracle Cloud (OCI), vùng Singapore**. Giai đoạn đầu: **một VPS ARM (Ampere A1) 2 CPU / 4 GB RAM** chạy toàn bộ backend bằng Docker Compose; dùng thêm OCI Vault (khóa cho token broker), Object Storage (lưu tạm 7 ngày, sao lưu DB), Email Delivery | Chi phí thấp; OCI miễn phí 10 TB băng thông ra mỗi tháng — hợp với proxy/relay. Một máy là điểm lỗi duy nhất: chỉ đủ cho dev, staging và beta kín; lộ trình mở rộng ở §3.7. |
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
        │                           └─ cấp vé truy cập ngắn hạn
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

Nguyên tắc: server **không bao giờ** có khóa nội dung; **mọi quyết định quyền nằm ở app nghiệp vụ**; `proxy`/`relay` chỉ thực thi những gì có vé hợp lệ; chỉ `token-broker` chạm vào refresh token cloud; `proxy` và `relay` không lưu trạng thái, chạy nhiều bản, mở rộng độc lập (spec §4.4, §12.1, §14).

**Vì sao vẫn tách `token-broker`, `proxy`, `relay` khỏi app dù cùng ngôn ngữ:**
- `token-broker` giữ quyền dùng khóa trong OCI Vault — tách tiến trình, container và mạng riêng, thông tin xác thực riêng để lỗi ở app không làm lộ token (spec §4.4).
- `proxy`/`relay` chịu tải băng thông lớn, cần mở rộng và giới hạn tài nguyên riêng; viết bằng Axum/Tokio thuần, phụ thuộc tối thiểu, không cần phần full-stack của framework.

**Ranh giới giữa app và các dịch vụ:**
- **Vé truy cập:** app kiểm tra quyền rồi cấp vé ký Ed25519 (PASETO v4.public), sống vài phút, ghi rõ space/đối tượng/thao tác/khoảng byte/thiết bị. `proxy`/`relay` xác minh vé bằng khóa công khai, **không** truy vấn CSDL nghiệp vụ. Thu hồi có hiệu lực vì vé ngắn hạn và lease được làm mới qua app.
- **Gọi nội bộ:** job/workflow của app gọi `token-broker` qua API nội bộ có mTLS, kèm khóa idempotency. Kiểu dữ liệu vé và yêu cầu nội bộ nằm trong một crate dùng chung (`contracts`), nên lệch hợp đồng bị bắt lúc build thay vì lúc chạy.
- **Dữ liệu:** `token-broker` có schema riêng (bảng token đã mã hóa) với tài khoản CSDL riêng; app chỉ lưu tham chiếu đến kết nối cloud, không đọc được token.

---

## 3. Lựa chọn công nghệ chi tiết

### 3.1. Mật mã (lõi Rust) — *[Chốt ở G2, bắt buộc thẩm định độc lập]*

Thiết kế đầy đủ (cây khóa, khóa space theo epoch, bảo vệ siêu dữ liệu) nằm ở **spec §4.3a**. Bảng dưới là lựa chọn thư viện để hiện thực nó.

| Nhu cầu | Ứng viên | Ghi chú cần kiểm chứng |
|---|---|---|
| Mã hóa tệp lớn, **truy cập ngẫu nhiên** để tua video | (a) Thư viện cài đặt cấu trúc STREAM/Streaming AEAD có hỗ trợ seek (ví dụ crate `aead` stream của RustCrypto, hoặc định dạng/thư viện `age` có đọc seek); (b) Tink Streaming AEAD (AES-GCM-HKDF) | Yêu cầu: không tự ghép nonce/chunk (spec §4.3). Chọn thư viện có API seek sẵn và đã được review; nếu không có trên Rust thì cân nhắc Tink qua binding. libsodium `secretstream` **không** phù hợp cho tua vì chỉ đọc tuần tự. |
| Khóa danh tính, ký manifest | X25519 + Ed25519 (`x25519-dalek`, `ed25519-dalek`); chừa chỗ ML-DSA-65 (`libcrux-ml-dsa` hoặc `aws-lc-rs`) cho chữ ký lai | Lưu ở dạng được bọc bởi khóa phần cứng (xem dưới). Bật chữ ký lai khi thư viện qua G2. |
| Bọc khóa space cho thiết bị thành viên | **HPKE (RFC 9180) với KEM lai X25519 + ML-KEM-768** (X-Wing) — `hpke-rs` + `libcrux-ml-kem` (ML-KEM đã kiểm chứng hình thức) | Hậu lượng tử từ bản đầu; gắn với danh tính khóa đã xác minh (FR-05). Kiểm tra tương thích giữa các thư viện bằng vector kiểm thử. |
| Dẫn xuất từ mật khẩu két | **Argon2id** (`argon2` crate) | Tham số đo trên máy thấp nhất (O9) ở G3. |
| Kênh ghép cặp chuyển két | **Noise Protocol** (`snow`), mẫu có PSK từ QR; trộn bí mật ML-KEM-768 vào PSK | QR chứa bí mật ngẫu nhiên đủ mạnh → không cần PAKE; nếu cho nhập mã ngắn thì dùng PAKE (CPace/SPAKE2). Lớp ML-KEM chống thu thập để giải mã sau. |
| Khóa gắn phần cứng | iOS Secure Enclave / Android Keystore (StrongBox nếu có) | **Lưu ý:** Secure Enclave chỉ hỗ trợ **P-256**, không có X25519/Ed25519. Thiết kế: khóa P-256 phần cứng dùng để ký yêu cầu API (§4.4) và bọc khóa E2EE; khóa X25519/Ed25519 sinh trong lõi Rust, lưu đã bọc. |
| Đường truyền | TLS 1.3; trao đổi khóa lai X25519MLKEM768 (`rustls` + `aws-lc-rs` phía server; phía app theo hỗ trợ của hệ điều hành); ghim khóa công khai có pin dự phòng | Đo hỗ trợ thực tế trên iOS 16+/Android 10+ ở G1. |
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
| Thiết bị, phiên ký bằng khóa thiết bị | Middleware, requests | Middleware xác minh chữ ký **P-256** (`p256`), chống phát lại; “thiết bị tin cậy + xác thực lại” cho thao tác nhạy cảm (§4.4) |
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
| `proxy` | Luồng ciphertext space, range request, upload hai pha | Không trạng thái; xác minh vé; backpressure; nhiều vùng. |
| `relay` | Chuyển két thời gian thực và lưu tạm | Object Storage, lifecycle tự xóa sau 7 ngày; vé gắn với cặp thiết bị; chỉ máy đích tải về. |

Thành phần ngoài: OCI Email Delivery, APNs/FCM, OCI Object Storage, OCI Vault.

**Đường lùi nếu Laravel Rust không qua S11:** giữ nguyên cấu trúc, thay framework bằng **Axum + sqlx** và thư viện hàng đợi (ví dụ `apalis`) — chi phí chuyển thấp vì framework vốn chạy trên Axum/Tokio và logic nghiệp vụ được giữ trong crate `domain` không phụ thuộc framework (xem §4). Phương án Laravel PHP + Rust (bản 1.1 của tài liệu này) vẫn còn nếu đội muốn hệ sinh thái đã ổn định.

**Provider adapter:** một trait Rust chung + bảng năng lực, nằm trong `token-broker`/`proxy` (app chỉ biết tên provider và trạng thái kết nối); Google Drive API v3 (`drive.file` hoặc `drive.appdata` — chốt ở G1), Microsoft Graph (App Folder), CloudKit Web Services cho iCloud (spike, giả định không đạt). Kiểm thử hợp đồng chạy hằng đêm với tài khoản thử.

### 3.5. Vận hành và chất lượng

- **Môi trường:** giai đoạn đầu dev/staging chung VPS nhưng tách database và tên miền; production tách compartment OCI (và máy riêng) trước beta công khai; dữ liệu thử không dùng dữ liệu thật.
- **CI/CD:** GitHub Actions; build có ký; SBOM (Syft), quét lỗ hổng (Grype/Dependabot, `cargo audit`/`cargo deny`); Clippy; Fastlane đẩy TestFlight / Play Internal Testing; triển khai backend kiểu rolling + feature flag.
- **Kiểm thử:** unit + vector kiểm thử (lõi Rust), kiểm thử HTTP song song của Laravel Rust cho route/middleware/policy, kiểm thử workflow (ngắt giữa chừng, deploy giữa chừng), UI test (XCUITest / Compose test), kiểm thử hợp đồng provider, kiểm thử tải proxy/relay (k6), tiêm lỗi (provider 429/503, mất vùng, tắt app giữa chừng) theo G4.
- **Sao lưu server:** WAL-G hoặc pgBackRest đẩy WAL liên tục + bản đầy đủ hằng ngày lên Object Storage ở **vùng khác** (ví dụ Tokyo), mã hóa trước khi gửi; boot volume backup của OCI, diễn tập khôi phục hằng quý (mục tiêu đề xuất RPO ≤ 15 phút, RTO ≤ 4 giờ).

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
| Email | OCI Email Delivery với SPF, DKIM, DMARC; tên miền gửi riêng cho OTP | Postmark | Theo dõi tỷ lệ vào thư rác trước phát hành. |
| Trực sự cố và trang trạng thái | Grafana Alerting + PagerDuty; trang trạng thái trên hạ tầng tách khỏi hệ thống chính | Better Stack | Trang trạng thái phải sống khi server chính sập (R17). |
| Hỗ trợ khách hàng | Help Scout hoặc Zendesk, có quy định không bao giờ xin mật khẩu két hay khóa khôi phục | Email thường | Mẫu trả lời chuẩn cho “quên mật khẩu, mất khóa”. |
| Dịch thuật | String Catalog (iOS), tài nguyên Android; Crowdin hoặc Lokalise khi thêm ngôn ngữ | Tự quản lý tệp | MVP chỉ Việt/Anh. |

### 3.7. Triển khai giai đoạn đầu trên VPS Oracle (ARM Ampere A1, 2 CPU, 4 GB RAM, Singapore)

**Bố trí trên một máy** (Docker Compose, mỗi dịch vụ một container, mạng nội bộ riêng):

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
- **Token broker trên cùng máy là điểm yếu đã biết:** ai chiếm được quyền root máy thì có thể dùng khóa trong Vault. Giảm thiểu: thông tin xác thực Vault chỉ container `token-broker` đọc được, OCI Vault chỉ cho thao tác giải mã với đúng khóa đó, theo dõi OCI Audit. **Chấp nhận cho dev và beta kín; phải tách máy trước beta công khai** (spec §4.4).
- Sao lưu PostgreSQL được mã hóa trước khi đẩy sang vùng khác.

**Máy này không đạt được mục tiêu của spec ở các điểm sau** (vì vậy chỉ dùng cho dev, staging và beta kín):
- Không có dự phòng: máy hỏng là toàn bộ space ngừng (spec R17, §12.1).
- RTO ≤ 4 giờ chỉ đạt nếu dựng lại máy bằng Terraform và khôi phục DB đã được diễn tập.
- Băng thông và CPU của một máy giới hạn số người xem video đồng thời; đo ở G3.

**Lộ trình mở rộng** (chốt ngưỡng chuyển bước bằng số đo ở G3):

| Bước | Khi nào | Thay đổi |
|---|---|---|
| 1 — Một máy | Dev, staging, beta kín | Như trên. |
| 2 — Tách vai trò | Trước beta công khai | Máy riêng cho `token-broker`; máy riêng cho proxy + relay; PostgreSQL có bản sao chạy chờ (hoặc OCI Database with PostgreSQL). |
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
- Chủ sản phẩm duyệt các mục [Đề xuất] của spec 1.16; giữ O7–O13 theo hạn đã ghi.
- Lập data map sơ bộ, mô hình đe dọa dạng bảng, danh sách thiết bị thử.
- Dựng monorepo, CI, VPS OCI (hardening, Docker Compose, Caddy, PostgreSQL, sao lưu sang vùng khác) cho dev/staging.
- **Đầu ra:** G0 được ký duyệt; backlog cho spike.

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

- **Đầu ra:** báo cáo G1 theo từng provider và cặp nền tảng; **khóa stack** (native hay Flutter; Laravel Rust hay đường lùi Axum); chốt O8, O13, và O7 nếu đủ dữ liệu.

### Giai đoạn 2 — Thiết kế mật mã, cổng G2 (≈ 6 tuần, chạy song song cuối GĐ1)
- Viết đặc tả định dạng: tệp, manifest, sao lưu, gói chuyển két, bọc khóa, ghép cặp, khóa bộ đệm do server cấp, xác minh khóa khôi phục cho đổi email.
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
- Chốt O9, O10 (P50/P95, SLO, RPO/RTO), kích thước phần mã hóa, tham số Argon2id; dự toán chi phí băng thông proxy/relay.

### Giai đoạn 5 — Kiểm thử G4 và kiểm toán G5 (≈ 8–10 tuần, chồng lấn)
- G4: toàn bộ AC-01…AC-69, kiểm thử tải, tiêm lỗi, nâng cấp từ bản cũ, diễn tập khôi phục DB.
- G5: kiểm toán độc lập app iOS/Android, backend, token broker, mật mã (lần 2 trên code), chuỗi cung ứng; sửa và kiểm tra lại lỗi nghiêm trọng/cao.

### Giai đoạn 6 — Phát hành G6 (≈ 4 tuần)
- Chốt O11, O12 (giá/gói), chính sách riêng tư, điều khoản, tư vấn pháp lý (R15), cơ chế chặn/báo cáo.
- Beta kín → phát hành theo tỷ lệ (staged rollout), theo dõi SLO, sẵn sàng playbook sự cố.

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
| Chủ sản phẩm | 1 | Duyệt đề xuất, chốt điểm mở |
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
| Giai đoạn đầu chạy trên một VPS 2 CPU / 4 GB | Máy hỏng là ngừng toàn bộ; thiếu tài nguyên khi xem video đồng thời; token broker chung máy với app | Chỉ dùng cho dev/staging/beta kín; sao lưu DB liên tục sang vùng khác và diễn tập khôi phục; giới hạn tài nguyên từng container; theo lộ trình §3.7 tách token broker và proxy/relay trước beta công khai |
| Phát hiện lỗi thiết kế mật mã muộn | Viết lại định dạng | Thẩm định thiết kế ở G2 trước khi code nhiều; định dạng có số phiên bản ngay từ đầu |

---

## 8. Việc cần làm ngay (2 tuần đầu)

1. Chủ sản phẩm duyệt spec 1.16 và tài liệu này (G0).
2. Tuyển/xác nhận kỹ sư lõi Rust và kỹ sư backend Rust; chốt định dạng vé truy cập trong crate `contracts`.
3. Tạo dự án OAuth thử trên Google Cloud và Microsoft Entra; tài khoản Apple Developer, Play Console.
4. Dựng monorepo + CI + môi trường dev; chốt nhóm A ở §3.6.
5. Bắt đầu S1, S4, S8 và S11 (các spike quyết định nhiều nhất) song song.
6. Liên hệ đơn vị kiểm toán mật mã để đặt lịch thẩm định thiết kế ở G2.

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
