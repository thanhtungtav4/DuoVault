# Đóng góp cho DuetVault

Tài liệu này là quy trình làm việc chung. Quy chuẩn viết code ở [docs/standards/coding-standards.md](docs/standards/coding-standards.md), quy tắc bảo mật và mật mã ở [docs/standards/security-rules.md](docs/standards/security-rules.md), các quyết định kiến trúc ở [docs/adr/](docs/adr/README.md), cách chia việc và cổng phát hành ở [docs/process/](docs/process/work-breakdown.md).

> CI (`.github/workflows/ci.yml`) chỉ chạy trên pull request, chỉ dùng runner Linux, và bỏ qua phần Rust/Android khi PR không đụng tới. iOS build/test trên máy có Xcode; `ios.yml` chỉ chạy khi bấm tay. Hook trên máy (`lefthook.yml`) chạy cùng các kiểm tra trước khi commit/push để ít tốn phút CI.

## 0. Cài đặt một lần

```bash
brew install lefthook gitleaks lychee rustup xcodegen openjdk@17
brew install --cask android-commandlinetools
lefthook install
```

Xcode cài từ App Store (cần cho iOS). Chi tiết từng phần: `core/README.md`, `backend/README.md`, `ios/README.md`, `android/README.md`, `infra/README.md`.

- **Trước commit:** quét bí mật, link nội bộ, mockup và ma trận AC đã sinh lại, `cargo fmt`, thông điệp commit.
- **Trước push:** `clippy` + test Rust nếu đổi Rust; unit test + lint Android nếu đổi Android.
- **CI trên PR:** chạy lại các kiểm tra trên (job `Docs`, `Rust`, `Android` là required checks); job `Rust` còn chạy DB static check (`backend/db/check_static.py`) và migration runner tests (`backend/db/test_migration_runner.py`).
- Push thẳng `main` không chạy CI (chỉ pull request và bấm tay), nên đừng dựa vào CI để bắt lỗi sau khi code đã vào `main`.

## 1. Nguồn sự thật

| Câu hỏi | Xem ở đâu |
|---|---|
| Sản phẩm phải làm gì | `spec/spec-ung-dung-ket-anh-video.md` bản 1.20 (FR, AC, O, R) |
| Số chuẩn kỹ thuật/chính sách sản phẩm | `docs/process/cto-decisions-2026-12-20.md` (mã CTO-…); spec §14.2 là bảng chỉ mục trỏ về nguồn đó |
| Dùng công nghệ gì, làm theo thứ tự nào | `docs/plan/ke-hoach-trien-khai-va-cong-nghe.md` bản 1.9 |
| Vì sao đã chọn như vậy | `docs/adr/` |
| Màn hình trông thế nào | `design/mockup/` (sinh từ `design/tools/build_mockup.py`; đã đồng bộ tên DuetVault/spec 1.20 ngày 20/12/2026, 54 màn theo `design/mockup/flow-audit.md`; giá placeholder “Chưa công bố giá” vì O11/O12 chưa chốt, chưa tra cứu thương hiệu chính thức, không tick gate nào) |

- Tên công khai là **DuetVault**; DuoVault là codename nội bộ/tên repo hiện tại, không đổi tên repo/package nếu chưa có quyết định riêng. Kỹ thuật/chính sách sản phẩm do Ember CTO duyệt/ghi nhận; chi tiền/pháp lý/phát hành cho người dùng thật thuộc Smith.
- Khi spec/code lệch quyết định CTO thì **quyết định CTO thắng** và phải sửa cả hai trong cùng một PR (kèm mã CTO); không sửa một phía rồi để phía kia lệch, không tự đặt hằng số số chuẩn ngoài spec §14.2/quyết định CTO.
- Code mâu thuẫn với spec là lỗi của một trong hai bên: sửa spec qua PR riêng (tăng phiên bản, ghi changelog) trước, rồi mới sửa code.
- File `.md` là bản gốc; `.docx` và mockup HTML là bản sinh ra, không sửa tay.

## 2. Nhánh

- `main` luôn ở trạng thái build được và qua CI. Không push thẳng lên `main`; mọi thay đổi đi qua Pull Request.
- Tên nhánh: `<loại>/<phạm-vi>-<mô-tả-ngắn>`, chữ thường, gạch nối, không dấu.
  - Ví dụ: `feat/core-stream-aead`, `fix/backend-lease-clock-skew`, `docs/spec-v1-18`, `spike/s4-ios-video-seek`.
- Nhánh spike (`spike/…`) dùng cho Giai đoạn 1: được phép code thử, **không merge vào `main`**; kết quả ghi thành báo cáo trong `docs/spikes/` và (nếu dẫn tới quyết định) một ADR.
- Nhánh sống ngắn: mục tiêu dưới 3 ngày làm việc. Việc lớn chia nhỏ hoặc giấu sau feature flag.

## 3. Commit

Theo [Conventional Commits](https://www.conventionalcommits.org/):

```
<loại>(<phạm vi>): <tóm tắt ở thể mệnh lệnh, ≤ 72 ký tự>

<thân: vì sao thay đổi, không cần kể lại diff>

Refs: FR-09a, AC-39
```

- **Loại:** `feat`, `fix`, `refactor`, `perf`, `test`, `docs`, `build`, `ci`, `chore`, `security`.
- **Phạm vi:** `core`, `ios`, `android`, `backend`, `broker`, `proxy`, `relay`, `infra`, `spec`, `plan`, `design`, `tools`.
- Tóm tắt viết tiếng Anh hoặc tiếng Việt đều được, nhưng thống nhất trong một PR.
- Ghi mã FR/AC/O/R của spec ở dòng `Refs:` khi commit thực hiện hoặc thay đổi một yêu cầu.
- Thay đổi phá tương thích (định dạng tệp, API, schema) thêm `!` sau loại và mục `BREAKING CHANGE:` trong thân.
- Một commit làm một việc. Không trộn format lại toàn tệp với thay đổi logic.

## 4. Pull Request

Mỗi PR cần có:

1. **Mô tả:** làm gì, vì sao, liên quan FR/AC nào.
2. **Cách kiểm tra:** lệnh đã chạy, ảnh chụp/quay màn hình nếu đổi UI.
3. **Ảnh hưởng bảo mật:** “không” hoặc mô tả ngắn (xem mục 6).
4. **Checklist:**
   - [ ] CI xanh (format, lint, test).
   - [ ] Có test cho hành vi mới hoặc lỗi vừa sửa.
   - [ ] Đã cập nhật spec/ADR/README nếu thay đổi hành vi hoặc quyết định.
   - [ ] Không có bí mật, dữ liệu thật, email/ảnh cá nhân trong diff.

Kích thước: ưu tiên dưới ~400 dòng thay đổi (không tính file sinh ra). PR lớn hơn phải nêu lý do.

Merge bằng **squash merge**; tiêu đề PR theo đúng định dạng commit ở mục 3.

## 5. Review

| Vùng thay đổi | Số người duyệt tối thiểu |
|---|---|
| Tài liệu, mockup, tooling | 1 |
| Code app, backend, infra | 1 |
| `core/` phần mật mã, định dạng tệp, giao thức ghép cặp, cấp khóa; `token-broker`; xác thực/phiên; xử lý refresh token | **2**, trong đó 1 người thuộc nhóm bảo mật |
| Thay đổi định dạng trên đĩa/trên dây, schema CSDL | 2 |

Người review kiểm tra: đúng spec, có test, lỗi xử lý đầy đủ, không rò dữ liệu nhạy cảm vào log, không thêm phụ thuộc chưa được duyệt.

## 6. Khi nào PR có “ảnh hưởng bảo mật”

Đánh dấu và kéo người duyệt bảo mật vào nếu PR:

- động vào khóa, nonce, hàm băm, KDF, ngẫu nhiên, so sánh hằng thời gian;
- đổi định dạng tệp, manifest, gói sao lưu, gói chuyển két, vé truy cập;
- đổi luồng xác thực, phiên, quyền, ma trận quyền space, lease;
- thêm log, metric, trace, báo lỗi có thể chứa dữ liệu người dùng;
- thêm hoặc nâng cấp phụ thuộc trong `core/`, `token-broker/`, hoặc thư viện mật mã ở bất kỳ đâu;
- động vào cấu hình hạ tầng mở cổng, IAM, Vault, chứng chỉ.

## 7. Phụ thuộc mới

- Nêu trong PR: tên, phiên bản, giấy phép, mức độ bảo trì, vì sao không dùng thứ đã có.
- Giấy phép chấp nhận: MIT, Apache-2.0, BSD, ISC, Zlib, MPL-2.0. Khác thì hỏi trước.
- Rust: ghim phiên bản trong `Cargo.lock` (commit file này cho cả binary lẫn workspace). CI đã dựng (`.github/workflows/ci.yml`, action pin theo SHA từ commit `913748b`); khi job Rust chạy, nó chạy `cargo-deny@0.22.3` (`cargo deny check`) để chặn giấy phép và advisory. Chưa có bằng chứng CI xanh: CI chỉ trigger trên pull request/bấm tay, các push thẳng `main` gần đây không trigger CI.

## 8. Báo lỗ hổng bảo mật

Không mở issue công khai cho lỗ hổng. Liên hệ riêng chủ repo qua GitHub Security Advisories (“Report a vulnerability”) khi tính năng này được bật.
