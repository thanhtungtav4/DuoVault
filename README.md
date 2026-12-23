# DuetVault

Két ảnh/video riêng tư mã hóa đầu cuối, kèm space chia sẻ có kiểm soát cho hai người (iOS + Android). Tên công khai là **DuetVault**; **DuoVault** chỉ còn là codename nội bộ và tên repo hiện tại (không đổi tên repo/package trong đợt đồng bộ docs này). Mockup đã đồng bộ tên DuetVault/spec 1.20 (20/12/2026), 54 màn (nguồn `design/mockup/flow-audit.md`); giá chỉ là placeholder “Chưa công bố giá” vì O11/O12 chưa chốt, tên chưa tra cứu thương hiệu chính thức, không tick gate nào.

**Trạng thái 24/12/2026 (mốc code `d1a95d7` đã push, trước commit đồng bộ docs này):** AC 25 phủ-chính / 24 một-phần / 20 chưa / 0 đạt. PG17 thật Dot áp `0000–0024`, ledger 24 (PR #19 fixture merge `4c7c2a5`) ([bằng chứng](docs/verification/pg17-disposable-apply.md)); schema `0025–0031` là nháp CHƯA proven trên PG17 thật, chờ Dot chạy lại + cross-review. Finding Dot đã sửa phía code/checker, chưa đóng tới khi Dot chạy lại PG17 thật + cross-review: preflight `0025–0027` derivation (`99beda7`+`50ab084`), BLOCK `0024` COMMIT genesis→slice `0029`, account-lock validator→`0030`, fixture publication admin disposable (`afb125d`/`489836b`), legacy pending provenance domain `45af141` (không slice SQL), recovery-revoke→`0031` (`d1a95d7`); schema `0025–0031` là nháp CHƯA proven trên PG17 thật, chờ Dot chạy lại + cross-review. Schema `0020–0031` là append-after-grants; registry 36 mã công khai. PR #17 đã merge (`6f96c50`; chỉ ghi nhận đã merge, không suy ra kết quả CI/thiết bị). Dependabot #8 đang HOLD và #18 (Gradle) chưa có verdict. Fix P0 Docker/P1 `dev.sh`/planner/closure-audit purge/CI PG17 đã vào main, chờ Dot cross-review. App chưa nối DB, executor production chưa có. Residual chính: G1 persistence/API/giao dịch DB, staging/provider/thiết bị thật; G2 crypto chưa khóa. G0 chưa ký, không gate nào tick thêm vì trạng thái này.

## Tài liệu

| Thư mục | Nội dung |
|---|---|
| `spec/` | Đặc tả sản phẩm và nghiệp vụ — bản hiện hành **v1.21** (`.md` là bản gốc, `.docx` xuất từ đó). `spec/archive/` giữ bản v1.0 ban đầu. |
| `docs/plan/` | Kế hoạch triển khai và lựa chọn công nghệ — **v1.14**, dựa trên spec 1.21 (Laravel Rust, lõi Rust + Swift/Kotlin, Docker cục bộ G0, staging VPS Oracle ARM Singapore từ đầu G1). |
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
