//! The disposable PG17 runner alone enables the real-DB fixture test module.
//! Nothing here enables a normal executable's device-proof provider.
fn main() {
    println!("cargo::rustc-check-cfg=cfg(pg17_tests)");
    println!("cargo::rerun-if-changed=build.rs");
    println!("cargo::rerun-if-env-changed=DUETVAULT_TEST_PG17_ADMIN_URL");
    if std::env::var_os("DUETVAULT_TEST_PG17_ADMIN_URL").is_some() {
        println!("cargo::rustc-cfg=pg17_tests");
    }
}
