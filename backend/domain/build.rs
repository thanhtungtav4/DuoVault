//! Enable only the narrow persistence test gateway when the official PG17
//! harness explicitly compiles the fixture. The normal domain API is unchanged.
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
