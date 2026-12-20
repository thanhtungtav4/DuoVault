# core — lõi Rust dùng chung

Định dạng tệp, mật mã, manifest, máy trạng thái dùng chung cho iOS và Android (ADR-0002), xuất qua UniFFI.

```bash
cargo test -p duovault-core
# Sinh binding (cần build thư viện trước):
cargo build -p duovault-core
cargo run -p uniffi-bindgen -- generate --library target/debug/libduovault_core.dylib --language swift --out-dir target/bindings/swift
```

Đóng gói XCFramework (iOS) và AAR qua `cargo-ndk` (Android) là phần của spike S8; app chưa gọi lõi.

Chưa có mã mật mã. Mọi thay đổi ở đây theo `docs/standards/security-rules.md` và cần 2 người duyệt.

## Skeleton hiện tại

Bề mặt UniFFI khung fail-closed: `core_version`/`format_version` (= 0, chưa có định dạng), `CoreError` phẳng không payload, `CoreSession` luôn `Locked` với `lock()` idempotent và `require_unlocked()` luôn lỗi — **không có đường mở khóa** trước G2. `validate_input_len` chỉ kiểm con số độ dài khai báo so với trần khung `MAX_SKELETON_FFI_INPUT_BYTES` (hằng không export qua UniFFI), thuần advisory — không enforce dữ liệu thật, không phải giới hạn sản phẩm/định dạng/khúc; API nhận byte/tệp thật sau này phải tự kiểm độ dài thật bên trong core, streaming theo khúc, trần tổng theo phiên, và thay hằng này. App chưa nối vào lõi; đóng gói S8 chưa làm. Phần khung này không chứng minh mật mã, định dạng hay tiến độ S8/G1/G2/AC.
