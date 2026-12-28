//! Enable only the narrow persistence test gateway when the official PG17
//! harness explicitly compiles the fixture. The normal domain API is unchanged.
fn main() {
    println!("cargo::rustc-check-cfg=cfg(pg17_tests)");
    println!("cargo::rerun-if-changed=build.rs");
    println!("cargo::rerun-if-env-changed=DUETVAULT_TEST_PG17_ADMIN_URL");
    if std::env::var_os("DUETVAULT_TEST_PG17_ADMIN_URL").is_some() {
        println!("cargo::rustc-cfg=pg17_tests");
    }
}
