# DuetVault

Két ảnh/video riêng tư mã hóa đầu cuối, kèm space chia sẻ có kiểm soát cho hai người (iOS + Android). Tên công khai là **DuetVault**; **DuoVault** chỉ còn là codename nội bộ và tên repo hiện tại (không đổi tên repo/package trong đợt đồng bộ docs này). Mockup đã đồng bộ tên DuetVault/spec 1.20 (20/12/2026), 54 màn (nguồn `design/mockup/flow-audit.md`); giá chỉ là placeholder “Chưa công bố giá” vì O11/O12 chưa chốt, tên chưa tra cứu thương hiệu chính thức, không tick gate nào.

**Trạng thái 24/12/2026:** Mốc code `bd88e66` đã push (trước commit đồng bộ docs này), AC 25/24/20/0; PG17 thật Dot áp `0000–0024`, ledger 24 (PR #19 fixture merge `4c7c2a5`; [bằng chứng](docs/verification/pg17-disposable-apply.md)); schema `0025–0032` đã push nhưng CHƯA proven trên PG17 thật, chờ Dot chạy lại + cross-review, finding Dot chưa đóng. Finding Dot đã sửa phía code/checker, chưa đóng tới khi Dot chạy lại PG17 thật + cross-review: preflight `0025–0027` derivation (`99beda7`+`50ab084`, bổ sung conkey first-reference + simple CASE searched theo quan sát PG17 thật `c170fc2` — sửa theo quan sát không phải đã áp/proven), BLOCK `0024` COMMIT genesis→slice `0029`, account-lock validator→`0030`, fixture publication admin disposable (`afb125d`/`489836b`), legacy pending provenance domain `45af141` (không slice SQL), recovery-revoke→`0031`, trục thao tác cuối + begin đầu tiên→`0032` (`567844a`…`f9c4d69`, checker 6427/2642 đo lại 24/12/2026). Schema `0020–0032` append-after-grants, registry 36 mã công khai. Adapter/endpoint fake/in-memory: grant/evidence/token bind phiên presenter fail-closed generic (`cfd1521`, `02a9c63`, `aa10d9e`, `e0b6b80`, `155bbe4`), endpoint chuyển két mười thao tác presenter một `public_code` generic (`970eef8`…`c4ce8a7`), sổ grant nguyên tử thêm trục phiên presenter + nối revoke/enroll phê duyệt hai pha mô phỏng CAS (`b373971`, `053e796`, `6c1e8d6`; không phải transaction DB), kho dev bind phiên bảy thao tác (`59dd569`) hợp nhất một `SessionLedger` dùng chung bundle+kho dev (`52080ec`; chỉ chung khi inject cùng handle, register qua kho dev không kiểm `Revoked`), facade login fake qua bundle kiểm `Revoked`, register một sổ rồi mới mint scope (`ed4bc6a`; không tự xác thực, chưa policy TTL phiên), logout presenter bind bộ ba generic/idempotent (`96e450d`), rate-limit phát hành OTP fake ba trục email/thiết bị/IP nối issuance, exact-retry bypass limiter, generic `otp.not_available` (`4f26a78`…`542f2c6`; chưa mail/mã/HMAC/lookup, chạm trần không phải lockout), retention sổ phiên prune bản ghi hết hạn kèm register chống brick fail-closed (`e3aaf46`…`1b162e8`; chỉ prune kèm register, tombstone chưa hết hạn vẫn chiếm trần tới `expires_at`, đồng hồ lùi có thể hồi sinh bản ghi chưa prune, chưa hết brick tuyệt đối, chưa policy TTL phiên thật), facade genesis fake hai store prepare/commit chỉ `plan_account_creation` mint phía app (`c2fad5c`, `bb06282`), sealed wrapper ledger-from-plan bind account+operation (`088482e`), exact-retry genesis ack receipt bind ceremony hai phía generic (`7fb4605`, `8896a7d`), bundle bind operation genesis không ack transplant khác operation (`2254616`; nguyên tử chỉ ở hai store, caller drop outcome là genesis nửa vời, không duy nhất toàn cục email/thiết bị/operation, transplant cùng operation khác intent còn residual, khẳng định ceremony/OTP/vault là kỷ luật call-site), rate-limit genesis fake hai trục thiết bị/IP (≤5/≤20 mỗi giờ, cửa sổ trượt nửa mở `(now − 3_600, now]`, không trục email/toàn cục tránh khóa-nạn-nhân/tự DoS) đứng trước facade, admission đầu tiên, tiêu hao không hoàn/không reset khi thành công, exact-retry bypass limiter, generic `account.creation_not_available` (`0ab6dc4`; chạm trần không phải lockout), component rate-limit login attempt fake hai trục thiết bị/IP (≤20/≤60 mỗi giờ, không trục email/tài khoản tránh khóa-nạn-nhân/oracle liệt kê, không đếm OTP/khóa khôi phục, generic `auth.not_available`, không hoàn/không reset/không bypass) CHƯA nối dây — không consumer ngoài export `lib.rs`, không nối facade login (chạm trần không phải lockout), BLOCK expose HTTP genesis/login vẫn nguyên tới khi có xác thực thật + persistence/đa tiến trình/suy digest-proxy/chống lạm dụng tầng HTTP, grandfather fail-closed không API backfill (`fd2893c`/`8830056`: exact-retry không ack, slot pending không chữa đầu sổ cũ; residual grandfather CÒN MỞ tới G1, quần thể >0 là quyết định Smith + slice provenance riêng, không tuyên bố quần thể thật = 0), preflight G1 grandfather (`875ad97`..`f67c27d`: `GRANDFATHER_PREFLIGHT_COUNT_SQL` read-only một SELECT hai count + evaluator fail-closed chỉ (0,0) qua + hợp đồng executor; CHƯA chạy PG17 thật/quần thể thật, chưa executor thật, residual còn mở, preflight = 0 không chứng minh mọi đầu sổ load được), endpoint hệ thống sessionless fake/in-memory bốn thao tác chuyển két (`bb5126f`/`313ffce` confirm relay cleanup hai khẳng định tươi riêng; `0f8f01c`/`bd88e66` observe/fail/invalidate assertion worker riêng không hoán đổi compile-time; actor snapshot đúng `None`, cửa sổ 900s, sàn `observed_at >= last_event_at`, generic `vault.transfer_not_available`, exact-retry cần assertion tươi; không phải auth worker thật, không suy ra HTTP/router) — BLOCK sub-scope worker chưa đóng (auth worker/scheduler thật G1, xác minh xoá relay vật lý thật, effectuate sessionless), mint assertion là kỷ luật call-site, caller gọi thẳng domain vẫn qua, fail cause là khai báo worker không phải bằng chứng độc lập, invalidate dựa snapshot server-asserted, CAS/audit/outbox là nghĩa vụ caller, NoChange/AlreadyApplied nội bộ cấm expose HTTP, timing/rate-limit worker chưa xử lý, workspace 3.126 test. Toàn bộ fake/in-memory một tiến trình/Mutex, mất khi restart: app chưa nối DB, chưa HTTP/DTO/credential/token/cookie thật, executor production chưa có, crypto chưa khóa, G0 chưa ký, không tick gate. PR #17 đã merge (`6f96c50`; chỉ ghi nhận đã merge, không suy ra CI xanh/kết quả thiết bị); Dependabot #8 đang HOLD và #18 (Gradle) chưa có verdict; fix P0 Docker/P1 `dev.sh`/planner/closure-audit purge/CI PG17 đã vào main, chờ Dot cross-review; residual G1/G2 còn nguyên. Parent báo Dot chạy Docker Compose trên Mac PASS 24/12/2026, nhưng repo chưa có chi tiết mốc code/provider/lệnh/output, chưa phải bằng chứng cross-review, chưa đóng D9/ô G0.

## Tài liệu

| Thư mục | Nội dung |
|---|---|
| `spec/` | Đặc tả sản phẩm và nghiệp vụ — bản hiện hành **v1.21** (`.md` là bản gốc, `.docx` xuất từ đó). `spec/archive/` giữ bản v1.0 ban đầu. |
| `docs/plan/` | Kế hoạch triển khai và lựa chọn công nghệ — **v1.19**, dựa trên spec 1.21 (Laravel Rust, lõi Rust + Swift/Kotlin, Docker cục bộ G0, staging VPS Oracle ARM Singapore từ đầu G1). |
| `design/mockup/` | Mockup v2 (tối sang trọng, 54 màn): `mockup-app.html` xem toàn bộ, `prototype.html` bấm chuyển màn, `flow-audit.md` danh sách luồng so với spec. `v1/` là bản sáng đầu tiên. Đã đồng bộ tên DuetVault/spec 1.20 (20/12/2026); giá placeholder “Chưa công bố giá” (O11/O12 chưa chốt), chưa tra cứu thương hiệu chính thức, không tick gate nào. |
| `design/tools/` | `build_mockup.py` sinh lại cả hai file mockup từ một nguồn; `icons.svg` là bộ icon. |
| `tools/docs/` | `md2docx.js` xuất `.md` sang `.docx`. |
| `docs/standards/` | Quy chuẩn code (`coding-standards.md`) và quy tắc bảo mật/mật mã bắt buộc (`security-rules.md`). |
| `docs/adr/` | Sổ quyết định kiến trúc: vì sao chọn monorepo, lõi Rust, Laravel Rust, PostgreSQL, OCI, bộ mật mã… |
| `docs/process/` | Chia việc (cây công việc, DoR/DoD, nhịp sprint), checklist cổng G0–G6, ma trận truy vết AC-01…69, và [quyết định CTO 20/12/2026](docs/process/cto-decisions-2026-12-20.md) — nguồn sự thật cho số chuẩn kỹ thuật/chính sách (spec §14.2 là bảng chỉ mục trỏ về đó; lệch thì CTO thắng, sửa cả hai cùng PR). Kỹ thuật/chính sách do Ember CTO duyệt/ghi nhận; chi tiền/pháp lý/phát hành thuộc Smith. |
| `docs/spikes/`, `docs/design-notes/` | Mẫu và nơi lưu báo cáo spike S1–S11, ghi chú thiết kế trước khi code. |
| `CONTRIBUTING.md` | Quy trình làm việc: nhánh, commit, Pull Request, review. |

## Cách làm việc với tài liệu

- Sửa file `.md`, rồi xuất lại `.docx`:

  ```bash
  npm install docx marked   # một lần, trong tools/docs
  node tools/docs/md2docx.js spec/spec-ung-dung-ket-anh-video.md spec/spec-ung-dung-ket-anh-video.docx
  ```

- Sửa mockup trong `design/tools/build_mockup.py` (không sửa trực tiếp file HTML), rồi chạy:

  ```bash
  python3 design/tools/build_mockup.py
  ```

- Ma trận AC sinh lại sau khi sửa bảng AC trong spec:

  ```bash
  python3 tools/docs/gen_ac_matrix.py
  ```

## Mã nguồn

| Thư mục | Nội dung | Chạy thử |
|---|---|---|
| `core/` | Lõi Rust dùng chung (UniFFI), vector kiểm thử | `cargo test -p duovault-core` |
| `backend/` | Workspace Cargo: `domain`, `contracts`, `runtime`, `app`, `token-broker`, `proxy`, `relay` | `cargo run -p duovault-app` |
| `ios/` | App iOS: Swift 6 + SwiftUI, project sinh bằng XcodeGen | `cd ios && xcodegen generate` |
| `android/` | App Android: Kotlin + Compose | `cd android && ./gradlew assembleDebug` |
| `infra/` | Dockerfile, Compose VPS (`infra/compose/docker-compose.yml`) + override dev cục bộ (`docker-compose.dev.yml`, chỉ dữ liệu giả), Terraform (chưa có) | `infra/scripts/dev.sh up` rồi `infra/scripts/dev.sh smoke` |
| `tools/` | Script tài liệu, git hook, đóng gói | |

Cài đặt công cụ: `CONTRIBUTING.md` §0.
