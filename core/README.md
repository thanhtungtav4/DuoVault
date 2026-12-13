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
