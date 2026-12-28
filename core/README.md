# core — lõi Rust dùng chung

Định dạng tệp, mật mã, manifest, máy trạng thái dùng chung cho iOS và Android (ADR-0002), xuất qua UniFFI.

```bash
cargo test -p duovault-core
# Sinh binding (cần build thư viện trước):
cargo build -p duovault-core
cargo run -p uniffi-bindgen -- generate --library target/debug/libduovault_core.dylib --language swift --out-dir target/bindings/swift
```

Đóng gói XCFramework (iOS) và AAR qua `cargo-ndk` (Android) là phần của spike S8; app chưa gọi lõi.

Trong `duovault-core` chưa có mã mật mã. Mọi thay đổi ở đây theo `docs/standards/security-rules.md` và cần 2 người duyệt.

## `vault-crypto/`: ứng viên định dạng v1, chưa dùng

Tệp mã hóa tua được, cây khóa két, cấp khóa cho thành viên space, danh mục có chữ ký chống quay lại bản cũ, ghép cặp hai máy bằng QR, chuyển két và bản sao lưu. Đây là bản thử để thẩm định ở G2: chỉ `vault-store` và `vault-dev` phụ thuộc nó và mọi dữ liệu mang phiên bản `0x8001`. Đặc tả từng byte: [`docs/design-notes/vault-crypto-v1-candidate.md`](../docs/design-notes/vault-crypto-v1-candidate.md).

```bash
cargo test -p duovault-vault-crypto
```

## `vault-store/`: kho két trên máy, mới dùng trong két thử

Nhập, xem, xóa, đổi mật khẩu và khôi phục két trên đĩa sao cho mất điện ở bất kỳ thao tác nào cũng không mất ảnh. Cũng là bản thử tới G2, đứng trên `vault-crypto`. Thiết kế: [`docs/design-notes/vault-store.md`](../docs/design-notes/vault-store.md).

```bash
cargo test -p duovault-vault-store
```

## `vault-dev/`: két thử cho simulator và emulator

Cầu nối UniFFI để app iOS bản Debug trên simulator thêm ảnh, mã hóa rồi xem lại. Chỉ dữ liệu giả. Đây là thư viện riêng, `duovault-core` không phụ thuộc nó, nên bản phát hành và bản chạy trên máy thật không có mã này. Thiết kế: [`docs/design-notes/dev-vault.md`](../docs/design-notes/dev-vault.md).

```bash
cargo test -p duovault-vault-dev
```

## `server-digest/`: băm có khóa, chỉ server

Crate riêng `duovault-server-digest` (ADR-0014 mục 6): HMAC-SHA-256 cho thẻ email, mã OTP, token phiên, tham chiếu xin mã và khóa bộ đếm, cộng 256 bit ngẫu nhiên từ hệ điều hành. Backend gọi crate này thay vì crate mật mã. Thuật toán, độ dài khóa và cách mã hóa thông điệp là **tạm** tới G2.

Nó không phải là feature của `duovault-core`: Cargo gộp feature khi build cả workspace, còn crate riêng thì không thể lọt vào thư viện di động nếu `duovault-core` không khai phụ thuộc. `server-digest/tests/mobile_boundary.rs` kiểm điều đó trên `Cargo.lock`.

## Skeleton hiện tại

Bề mặt UniFFI khung fail-closed: `core_version`/`format_version` (= 0, chưa có định dạng), `CoreError` phẳng không payload, `CoreSession` luôn `Locked` với `lock()` idempotent và `require_unlocked()` luôn lỗi — **không có đường mở khóa** trước G2. `validate_input_len` chỉ kiểm con số độ dài khai báo so với trần khung `MAX_SKELETON_FFI_INPUT_BYTES` (hằng không export qua UniFFI), thuần advisory — không enforce dữ liệu thật, không phải giới hạn sản phẩm/định dạng/khúc; API nhận byte/tệp thật sau này phải tự kiểm độ dài thật bên trong core, streaming theo khúc, trần tổng theo phiên, và thay hằng này. App chưa nối vào `duovault-core`; đóng gói S8 chưa làm. Phần khung này không chứng minh mật mã, định dạng hay tiến độ S8/G1/G2/AC.
