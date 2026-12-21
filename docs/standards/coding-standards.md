# Quy chuẩn code

Áp dụng cho toàn monorepo. Quy tắc bảo mật và mật mã nằm riêng ở [security-rules.md](security-rules.md) và **được ưu tiên** khi hai tài liệu khác nhau. Quy trình nhánh/commit/PR ở [CONTRIBUTING.md](../../CONTRIBUTING.md).

> Trạng thái: đây là quy chuẩn đã thống nhất trên giấy. Cấu hình công cụ (`rustfmt.toml`, `clippy.toml`, SwiftLint, detekt…) sẽ được thêm khi dựng monorepo ở Giai đoạn 0 và phải phản ánh đúng tài liệu này. Phần iOS/Android có thể đổi nếu spike S9 chọn Flutter thay cho native (xem ADR-0002).

## 1. Nguyên tắc chung

1. **Đúng trước, nhanh sau.** Tối ưu chỉ khi có số đo (G3).
2. **Nghiệp vụ không phụ thuộc framework.** Quy tắc space, quyền, lease, trạng thái nằm trong code thuần (crate `domain`, lõi Rust), gọi được và test được không cần HTTP, CSDL hay UI.
3. **Một nguồn cho định dạng.** Định dạng tệp, manifest, vé truy cập chỉ được định nghĩa một lần trong Rust (`core`, `contracts`); app và server dùng lại, không viết lại.
4. **Lỗi là giá trị.** Không nuốt lỗi; không dùng ngoại lệ/`panic` cho luồng nghiệp vụ.
5. **Không có dữ liệu nhạy cảm trong log.** Xem security-rules §4.
6. **Tên rõ hơn chú thích.** Chú thích giải thích *vì sao*, không kể lại code làm gì. Tham chiếu spec bằng mã (`// FR-08: lease hết hạn sau …`).
7. **Số chuẩn có một nguồn.** Mọi hằng số nghiệp vụ/bảo mật (quota, lease/vé, reauth/OTP, trần sổ, thông báo…) lấy từ spec §14.2 và [quyết định CTO 20/12/2026](../process/cto-decisions-2026-12-20.md) theo mã CTO; không tự đặt hằng số lệch trong code/chú thích. Khi spec/code lệch quyết định CTO thì quyết định CTO thắng và sửa cả hai trong cùng một PR.

## 2. Cấu trúc monorepo

```
/core            lõi Rust dùng chung + UniFFI; test-vectors/
/ios             app iOS
/android         app Android
/backend         workspace Cargo
  app/           HTTP API, WebSocket, queue, workflows (Laravel Rust)
  domain/        quy tắc nghiệp vụ thuần
  contracts/     kiểu vé truy cập, API nội bộ
  token-broker/  proxy/  relay/
/infra           Terraform, cloud-init, docker-compose
/tools           script build, sinh binding, kiểm thử tải
/docs            kế hoạch, ADR, quy chuẩn, báo cáo spike
/spec  /design
```

Hướng phụ thuộc cho phép (mũi tên = “được dùng”):

```
app ──► domain ◄── token-broker / proxy / relay
 │                         │
 └──► contracts ◄──────────┘
core (crate định dạng) ◄── backend crates cần đọc/kiểm định dạng
```

- `domain` **không** phụ thuộc `app`, framework web, ORM, hay client HTTP.
- `contracts` chỉ chứa kiểu dữ liệu và mã hóa/giải mã chúng; không chứa logic nghiệp vụ.
- App di động chỉ gọi lõi qua binding UniFFI; không gọi trực tiếp crate backend.

## 3. Rust (`core`, `backend`)

**Công cụ**
- `rustfmt` mặc định (edition 2021 trở lên), độ rộng dòng 100.
- `clippy` với `-D warnings`; bật thêm `clippy::pedantic` cho `core` và `token-broker`, cho phép tắt từng lint có lý do ghi tại chỗ.
- Phiên bản toolchain ghim trong `rust-toolchain.toml`.
- `cargo deny` (giấy phép, advisory, crate trùng), `cargo audit` trong CI.

**Tổ chức**
- Mỗi crate có `lib.rs` mỏng, xuất API công khai rõ ràng; mặc định mọi thứ `pub(crate)`.
- Module theo khái niệm nghiệp vụ (`space`, `invite`, `lease`), không theo loại kỹ thuật (`models`, `utils`).
- Kiểu mới cho định danh và giá trị có ràng buộc: `SpaceId(Uuid)`, `Epoch(u32)`, không truyền `String`/`u64` trần.
- Trạng thái máy trạng thái biểu diễn bằng `enum`; chuyển trạng thái là hàm trả `Result<NewState, TransitionError>`.

**Lỗi**
- Thư viện: `thiserror`, enum lỗi theo module. Binary/app: `anyhow` chỉ ở tầng ngoài cùng.
- Không `unwrap()`/`expect()` ngoài test và chỗ bất biến đã chứng minh (ghi lý do trong `expect("…")`).
- Không `panic!` qua ranh giới FFI; mọi hàm UniFFI trả `Result`.

**Bất đồng bộ**
- Tokio là runtime duy nhất. Không chặn trong task async (I/O đồng bộ, mật mã nặng như Argon2id → `spawn_blocking`).
- Mọi lời gọi mạng có timeout; mọi hàng đợi/kênh có giới hạn (backpressure).

**`unsafe`**
- Cấm trong code của dự án, trừ lớp FFI sinh tự động. `#![forbid(unsafe_code)]` ở `domain`, `contracts`, `token-broker`, `proxy`, `relay`.

**Test**
- Unit test cạnh code (`#[cfg(test)]`), test tích hợp trong `tests/`.
- Định dạng và mật mã: bắt buộc vector kiểm thử trong `core/test-vectors/`, chạy chung cho Rust, Swift, Kotlin.
- Logic có không gian đầu vào lớn (parser, máy trạng thái): thêm `proptest`; parser định dạng thêm fuzz (`cargo fuzz`).

## 4. Backend

- **API:** JSON qua HTTPS, đường dẫn có phiên bản (`/v1/...`), tên trường `snake_case`. Mô tả bằng OpenAPI, sinh từ code hoặc kiểm tra khớp với code trong CI.
- **Lỗi API:** một định dạng chung `{ "error": { "code": "lease.not_available", "message": "...", "retryable": false } }`, không có trường phiên bản API trong thân (phiên bản `v1` nằm trên đường dẫn). `code` chỉ lấy từ registry đóng trong `backend/contracts` (mã domain hiện có + `request.invalid`, `request.too_large`, `request.unsupported_version`, `service.unavailable`); server dựng lỗi qua `ApiError::from_public_code`, `message`/`retryable` suy từ registry (chỉ `service.unavailable` có `retryable: true`). `message` là chuỗi tĩnh generic cho người phát triển, không chứa dữ liệu người dùng, cấm hiển thị cho người dùng cuối — app tự dịch theo `code`. Client chấp nhận mã lạ đúng định dạng như mã opaque với `retryable: false`, bỏ qua trường lạ trong phản hồi, và áp trần độ dài mã/message/thân lỗi/thân health của contracts (parse qua helper `from_json_bytes` có trần, từ chối ký tự điều khiển/format/bidi trong `message` và trường health); transport vẫn tự đặt trần body riêng khi đọc từ mạng. Server serialize thân lỗi vào buffer và chỉ gửi khi thành công, không stream dở; health dựng/kiểm tra một lần lúc khởi động (`HealthResponse::try_ok`), không panic trong handler. HTTP status là hàm thuần của `code` theo registry trong `backend/contracts` (`request.invalid` 400; mọi `*_not_available` + `invite.invalid` + `request.unsupported_version` đồng nhất 404, cấm 410; `invite.join_limit_reached`/`space.owned_limit_reached`/`quota.app_quota_exceeded`/`quota.provider_capacity_exceeded` 409; `request.too_large` 413; `service.unavailable` 503), mã ngoài registry không có status mặc định, thân lỗi không chứa `http_status`/`Retry-After`; `Retry-After` (delta-seconds 1..=3600, không clamp/HTTP-date/mặc định, cấm sao chép nguyên header provider) chỉ gắn cho `service.unavailable`; trần body kiểm trước parse/cấp phát trên byte thật đã đọc (sau giải nén), `Content-Length` chỉ gợi ý reject sớm, vượt trần từ chối toàn bộ không cắt ngắn; wiring transport, trần từng endpoint, auth 401/403 và 429 chốt ở G1.
- **Idempotency:** thao tác tạo/ghi mà app có thể thử lại (tải lên hai pha, lời mời, thanh toán) nhận khóa `Idempotency-Key`.
- **CSDL:**
  - Migration chỉ tiến, có tên `YYYYMMDDHHMM_mo_ta.sql`; không sửa migration đã merge.
  - Bảng/cột `snake_case`, số nhiều cho bảng (`spaces`, `space_members`).
  - Mọi bảng có `created_at`, `updated_at` (UTC, `timestamptz`).
  - Khóa lạc quan bằng cột `policy_version` cho dữ liệu chính sách space (spec §9.1).
  - App nghiệp vụ và `token-broker` dùng schema và tài khoản CSDL riêng.
- **Job và workflow:** mỗi bước idempotent, chịu được chạy lại sau deploy; có checkpoint; ghi job cùng giao dịch với dữ liệu nghiệp vụ.
- **Thời gian:** server là nguồn thời gian cho lease và hạn; lưu và truyền UTC; tính sai lệch đồng hồ theo kết luận spike S10.
- **Cấu hình:** qua biến môi trường đọc một lần lúc khởi động vào struct có kiểu; thiếu biến bắt buộc thì không khởi động.

## 5. iOS (Swift)

- Swift 6 (strict concurrency), iOS 16+. SwiftUI, MVVM, Swift Concurrency (`async/await`, actor). ViewModel là `@MainActor final class … : ObservableObject` (Observation cần iOS 17, xem ADR-0008).
- DI bằng khởi tạo thủ công qua constructor; không dùng singleton toàn cục cho dịch vụ có trạng thái.
- Bật strict concurrency checking. Không dùng `DispatchQueue` mới khi đã có `async`.
- Tên theo Swift API Design Guidelines. Một kiểu chính mỗi tệp.
- Format: `swift-format` (hoặc SwiftFormat) + SwiftLint; cấu hình chốt ở GĐ0.
- Chuỗi hiển thị qua String Catalog, không viết cứng; tiếng Việt và tiếng Anh từ đầu.
- Test: XCTest/Swift Testing cho ViewModel, XCUITest cho luồng AC chính.

## 6. Android (Kotlin)

- Kotlin 2.x, Android 10 (API 29)+. Jetpack Compose + MVVM, Coroutines/Flow, Hilt (thêm khi có dịch vụ đầu tiên cần tiêm).
- Theo [Android architecture guide](https://developer.android.com/topic/architecture): UI → ViewModel → repository → lõi Rust/nguồn dữ liệu.
- Format/lint: ktlint (hoặc Spotless + ktfmt) và detekt; Android Lint mức lỗi cho bảo mật.
- Chuỗi trong `strings.xml` (vi, en). Không viết cứng màu/kích thước ngoài theme.
- Test: JUnit + Turbine cho Flow, Compose UI test cho luồng AC chính.

## 7. Giao diện chung (iOS và Android)

- Token thiết kế lấy từ mockup v2 (`design/tools/build_mockup.py`): màu nền `#0B0C0E`, bề mặt `#141619 / #1B1E22 / #24282D`, chữ `#F3F2EE` (100/72/56 %), nhấn ngọc `#6ADBBE`, cảnh báo vàng `#E5B970`, đỏ `#FF7A6B` **chỉ** cho sự cố bảo mật.
- Thang chữ 30/20/15/12, hai độ đậm. Khoảng cách theo lưới 4/8.
- Vùng chạm tối thiểu 44×44 pt / 48×48 dp. Hỗ trợ Dynamic Type / font scale và trình đọc màn hình.
- Mỗi màn có đủ trạng thái: đang tải, rỗng, lỗi, thành công.

## 8. Infra

- Terraform: một thư mục mỗi môi trường (`infra/envs/dev`, `staging`, `prod`) dùng module chung; state lưu từ xa có khóa.
- Image Docker build trong CI cho `linux/arm64`; không build trên VPS. Ghim image theo digest.
- Mọi thay đổi hạ tầng đi qua PR + `terraform plan` đính kèm.

## 9. Tài liệu

- Tiếng Việt cho spec, kế hoạch, ADR; code, tên định danh, thông điệp lỗi kỹ thuật bằng tiếng Anh.
- Mỗi thư mục cấp một có `README.md` ngắn: dùng để làm gì, chạy và test thế nào.
- Quyết định kiến trúc mới hoặc đổi quyết định cũ → ADR (xem `docs/adr/README.md`).
