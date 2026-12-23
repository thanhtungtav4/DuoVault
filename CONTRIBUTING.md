# Đóng góp cho DuetVault

Tài liệu này là quy trình làm việc chung. Quy chuẩn viết code ở [docs/standards/coding-standards.md](docs/standards/coding-standards.md), quy tắc bảo mật và mật mã ở [docs/standards/security-rules.md](docs/standards/security-rules.md), các quyết định kiến trúc ở [docs/adr/](docs/adr/README.md), cách chia việc và cổng phát hành ở [docs/process/](docs/process/work-breakdown.md).

> CI (`.github/workflows/ci.yml`) chạy trên pull request (`opened`/`synchronize`/`reopened`/`edited` — sửa tiêu đề, nội dung hay base kích hoạt lại workflow, nhưng không phải mọi job đều chạy thật: `Docs` và PostgreSQL 17 luôn bắt đầu, còn Rust/Android vẫn theo paths-filter và bước PostgreSQL 17 thật vẫn có thể bỏ qua theo điều kiện dưới), trên push lên `main` và khi bấm tay; chỉ dùng runner Linux. Rust/Android bị bỏ qua khi PR không đụng tới, và bước PostgreSQL 17 chỉ bỏ qua khi PR dưới 3000 file và không đụng vùng DB; PR từ 3000 file trở lên thì paths-filter không còn đáng tin nên mọi phần đều ép chạy (fail-closed). Đổi `.gitattributes` (gốc hay bất kỳ cấp nào) hay `.gitmodules` cũng ép chạy Rust, Android và PostgreSQL 17. iOS build/test trên máy có Xcode; `ios.yml` chỉ chạy khi bấm tay. Hook trên máy (`lefthook.yml`) chạy cùng các kiểm tra trước khi commit/push để ít tốn phút CI. Cấm dùng `[skip ci]` (và các biến thể `[ci skip]`, `[no ci]`, `[skip actions]`, `[actions skip]`) trong commit message hay tiêu đề PR, và cấm trailer `skip-checks: true`/`skip-checks:true` ở cuối commit message: chúng tắt CI và làm mất bằng chứng kiểm chứng theo SHA.

## 0. Cài đặt một lần

```bash
brew install lefthook gitleaks lychee rustup xcodegen openjdk@17
brew install --cask android-commandlinetools
lefthook install
```

Xcode cài từ App Store (cần cho iOS). Chi tiết từng phần: `core/README.md`, `backend/README.md`, `ios/README.md`, `android/README.md`, `infra/README.md`.

- **Trước commit:** quét bí mật, link nội bộ, mockup và ma trận AC đã sinh lại, `cargo fmt`, thông điệp commit.
- **Trước push:** `clippy` + test Rust nếu đổi Rust; unit test + lint Android nếu đổi Android.
- **CI trên PR:** chạy lại các kiểm tra trên. Required checks gồm `Docs`, `Rust`, `Android` và `PostgreSQL 17 fresh apply and resume`; job `Rust` còn chạy DB static check (`backend/db/check_static.py`) và migration runner tests (`backend/db/test_migration_runner.py`). Job `Rust`/`Android` bị paths-filter bỏ qua vẫn báo “Success” (đổi `.gitattributes` ở bất kỳ cấp nào hay `.gitmodules` thì cả hai đều chạy); job PostgreSQL 17 luôn báo check (chỉ bỏ qua bước chạy thật bên trong khi PR dưới 3000 file và không đụng `backend/db`, `tools/db`, `.github/workflows/ci.yml`, `.gitattributes` ở gốc hay bất kỳ cấp nào, hay `.gitmodules`; riêng guard của job này luôn chạy trước cả bước chạy thật lẫn bước bỏ qua và chặn mọi symlink/gitlink — mode `120000`/`160000` trong `git ls-files --stage` — ở bất kỳ đâu trong repo, nên không thêm symlink/submodule nếu chưa có allowlist tường minh kèm review bảo mật).
- **CI trên push `main`:** mỗi push/merge vào `main` chạy lại toàn bộ CI (gồm PostgreSQL 17) và là bằng chứng kiểm chứng sau merge gắn với đúng SHA đó — khi báo “CI xanh trên `main`” phải nêu SHA và lần chạy tương ứng, không suy từ CI của PR. Đây không phải lý do để push thẳng `main`: quy tắc ở mục 2 (mọi thay đổi qua PR, required checks xanh trước merge) vẫn giữ nguyên.
- **Cấm `[skip ci]` và trailer `skip-checks: true`:** không đặt `[skip ci]` hay biến thể (`[ci skip]`, `[no ci]`, `[skip actions]`, `[actions skip]`) trong commit message/tiêu đề PR, và không đặt trailer `skip-checks: true`/`skip-checks:true` ở cuối commit message. Reviewer thấy token/trailer này thì yêu cầu bỏ và chạy lại CI; thiếu check không bao giờ tính là xanh.
- **Bật required checks trên GitHub (việc Settings của Smith, chưa tuyên bố đã bật):** thứ tự bắt buộc là (1) merge thay đổi `ci.yml` vào `main` trước, (2) chờ lần chạy CI trên push `main` của đúng SHA merge đó và xác nhận đủ bốn tên check ở trên xuất hiện, rồi (3) Smith mới vào Settings thêm ruleset/branch protection cho `main` với bốn required status checks đó. Thêm required check trước khi workflow đã có trên `main` sẽ làm PR chờ một check không bao giờ báo. Các mục Settings liên quan cũng do Smith bật và tài liệu này không khẳng định chúng đã bật: require actions pinned to a full-length commit SHA (pin GitHub Actions), require review from Code Owners, require branches to be up to date before merging, và dismiss stale pull request approvals when new commits are pushed. Cho tới khi Smith bật và xác nhận, required checks ở trên là quy ước quy trình, chưa phải rào chắn GitHub tự cưỡng chế.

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
- Không dùng `[skip ci]` hay biến thể (`[ci skip]`, `[no ci]`, `[skip actions]`, `[actions skip]`) trong commit message, và không dùng trailer `skip-checks: true`/`skip-checks:true` ở cuối commit message: CI phải chạy để có bằng chứng theo SHA, kể cả trên push `main` sau merge.

## 4. Pull Request

Mỗi PR cần có:

1. **Mô tả:** làm gì, vì sao, liên quan FR/AC nào.
2. **Cách kiểm tra:** lệnh đã chạy, ảnh chụp/quay màn hình nếu đổi UI.
3. **Ảnh hưởng bảo mật:** “không” hoặc mô tả ngắn (xem mục 6).
4. **Checklist:**
   - [ ] CI xanh (format, lint, test) — gồm `Docs`, `Rust`, `Android`, `PostgreSQL 17 fresh apply and resume`; không dùng `[skip ci]`/biến thể trong tiêu đề PR hay commit và không dùng trailer `skip-checks: true`/`skip-checks:true` trong commit, thiếu check không tính là xanh. Sửa tiêu đề/nội dung/base (`edited`) kích hoạt lại workflow (`Docs`/PostgreSQL 17 luôn bắt đầu, Rust/Android vẫn theo paths-filter) nên gộp các lần sửa, tránh tốn phút CI.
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
- Rust: ghim phiên bản trong `Cargo.lock` (commit file này cho cả binary lẫn workspace). CI đã dựng (`.github/workflows/ci.yml`, action pin theo SHA từ commit `913748b`); khi job Rust chạy, nó chạy `cargo-deny@0.22.3` (`cargo deny check`) để chặn giấy phép và advisory. CI trigger trên pull request, push `main` và bấm tay; bằng chứng CI xanh phải gắn với đúng SHA/lần chạy đã quan sát (trên PR là head SHA, sau merge là SHA trên `main`), chưa quan sát lần chạy xanh cho SHA đó thì không tuyên bố đã xanh.

## 8. Báo lỗ hổng bảo mật

Không mở issue công khai cho lỗ hổng. Liên hệ riêng chủ repo qua GitHub Security Advisories (“Report a vulnerability”) khi tính năng này được bật.
