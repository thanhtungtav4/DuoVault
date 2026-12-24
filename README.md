# DuetVault

Két ảnh/video riêng tư mã hóa đầu cuối, kèm space chia sẻ có kiểm soát cho hai người (iOS + Android). Tên công khai là **DuetVault**; **DuoVault** chỉ còn là codename nội bộ và tên repo hiện tại (không đổi tên repo/package trong đợt đồng bộ docs này). Mockup đã đồng bộ tên DuetVault/spec 1.20 (20/12/2026), 54 màn (nguồn `design/mockup/flow-audit.md`); giá chỉ là placeholder “Chưa công bố giá” vì O11/O12 chưa chốt, tên chưa tra cứu thương hiệu chính thức, không tick gate nào.

**Trạng thái 24/12/2026:** Mốc code `51ebecd` đã push (trước commit đồng bộ docs này), AC 25/24/20/0; PG17 thật Dot áp `0000–0024`, ledger 24 (PR #19 fixture merge `4c7c2a5`) ([bằng chứng](docs/verification/pg17-disposable-apply.md)); schema `0025–0032` đã push nhưng CHƯA proven trên PG17 thật, chờ Dot chạy lại + cross-review, finding Dot chưa đóng. Finding Dot đã sửa phía code/checker, chưa đóng tới khi Dot chạy lại PG17 thật + cross-review: preflight `0025–0027` derivation (`99beda7`+`50ab084`), BLOCK `0024` COMMIT genesis→slice `0029`, account-lock validator→`0030`, fixture publication admin disposable (`afb125d`/`489836b`), legacy pending provenance domain `45af141` (không slice SQL), recovery-revoke→`0031`, trục thao tác cuối + begin đầu tiên→`0032` đã push (`567844a`…`f9c4d69`, checker 6427/2642); schema `0025–0032` đã push nhưng CHƯA proven trên PG17 thật, chờ Dot chạy lại + cross-review. Schema `0020–0032` append-after-grants, registry 36 mã công khai. Adapter bundle fake/in-memory (`b1b8252`, `610502b`, `16e1be9`, `a9c9800`), sổ tham chiếu chống A-B-A (`e281894`), endpoint fake bind scope lỗi generic (`7a49c31`), đối chiếu device/session scope (`85b5e23`, `4ad236a`), session revocation registry fake cùng Mutex/swap in-memory tới mốc `51ebecd`, workspace 2.873 test. Toàn bộ fake/in-memory: app chưa nối DB, chưa HTTP thật, executor production chưa có, crypto chưa khóa, G0 chưa ký, không tick gate. PR #17 đã merge (`6f96c50`; chỉ ghi nhận đã merge, không suy ra CI xanh/kết quả thiết bị); Dependabot #8 đang HOLD và #18 (Gradle) chưa có verdict; fix P0 Docker/P1 `dev.sh`/planner/closure-audit purge/CI PG17 đã vào main, chờ Dot cross-review; residual G1/G2 còn nguyên. Parent báo Dot chạy Docker Compose trên Mac PASS 24/12/2026, nhưng repo chưa có chi tiết mốc code/provider/lệnh/output, chưa phải bằng chứng cross-review, chưa đóng D9/ô G0; PG17 vẫn chờ rerun `0025–0032`, AC 25/24/20/0, crypto chưa khóa, G0 chưa ký.

## Tài liệu

| Thư mục | Nội dung |
|---|---|
| `spec/` | Đặc tả sản phẩm và nghiệp vụ — bản hiện hành **v1.21** (`.md` là bản gốc, `.docx` xuất từ đó). `spec/archive/` giữ bản v1.0 ban đầu. |
| `docs/plan/` | Kế hoạch triển khai và lựa chọn công nghệ — **v1.15**, dựa trên spec 1.21 (Laravel Rust, lõi Rust + Swift/Kotlin, Docker cục bộ G0, staging VPS Oracle ARM Singapore từ đầu G1). |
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
