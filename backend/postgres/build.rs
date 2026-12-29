//! Bật test tích hợp PostgreSQL 17 theo biến môi trường lúc build.
//!
//! `cargo test` không có trạng thái "skip" lúc chạy: một test tự `return` khi
//! thiếu CSDL sẽ được đếm là đạt. Vì vậy thiếu biến thì test được biên dịch
//! với `#[ignore]` và hiện là `ignored` kèm lý do.

fn main() {
    println!("cargo::rustc-check-cfg=cfg(pg17_tests)");
    println!("cargo::rerun-if-changed=build.rs");
    println!("cargo::rerun-if-env-changed=DUETVAULT_TEST_PG17_ADMIN_URL");
    if std::env::var_os("DUETVAULT_TEST_PG17_ADMIN_URL").is_some() {
        // Presence (including an empty value) is forbidden in release builds.
        // Never print the fixture variable's value.
        if std::env::var_os("PROFILE").as_deref() == Some(std::ffi::OsStr::new("release")) {
            eprintln!("DUETVAULT_TEST_PG17_ADMIN_URL is forbidden in release builds");
            std::process::exit(1);
        }
        println!("cargo::rustc-cfg=pg17_tests");
    }
}
