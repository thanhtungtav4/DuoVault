# DuoVault

Két ảnh/video riêng tư mã hóa đầu cuối, kèm space chia sẻ có kiểm soát cho hai người (iOS + Android).

## Tài liệu

| Thư mục | Nội dung |
|---|---|
| `spec/` | Đặc tả sản phẩm và nghiệp vụ — bản hiện hành **v1.16** (`.md` là bản gốc, `.docx` xuất từ đó). `spec/archive/` giữ bản v1.0 ban đầu. |
| `docs/plan/` | Kế hoạch triển khai và lựa chọn công nghệ — **v1.6** (Laravel Rust, lõi Rust + Swift/Kotlin, Oracle Cloud ARM Singapore). |
| `design/mockup/` | Mockup v2 (tối sang trọng, 38 màn): `mockup-app.html` xem toàn bộ, `prototype.html` bấm chuyển màn, `flow-audit.md` danh sách luồng so với spec. `v1/` là bản sáng đầu tiên. |
| `design/tools/` | `build_mockup.py` sinh lại cả hai file mockup từ một nguồn; `icons.svg` là bộ icon. |
| `tools/docs/` | `md2docx.js` xuất `.md` sang `.docx`. |
| `docs/standards/` | Quy chuẩn code (`coding-standards.md`) và quy tắc bảo mật/mật mã bắt buộc (`security-rules.md`). |
| `docs/adr/` | Sổ quyết định kiến trúc: vì sao chọn monorepo, lõi Rust, Laravel Rust, PostgreSQL, OCI, bộ mật mã… |
| `docs/process/` | Chia việc (cây công việc, DoR/DoD, nhịp sprint), checklist cổng G0–G6, ma trận truy vết AC-01…69. |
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

## Cấu trúc code dự kiến (kế hoạch §4)

```
/core       lõi Rust (+ UniFFI), test-vectors/
/ios        ứng dụng iOS
/android    ứng dụng Android
/backend    workspace Cargo: app (Laravel Rust), domain, contracts, token-broker, proxy, relay
/infra      Terraform (OCI), cloud-init, docker-compose
/tools      script build, sinh binding, kiểm thử tải
```
