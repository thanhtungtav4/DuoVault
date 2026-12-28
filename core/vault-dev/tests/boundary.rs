//! Két thử không được lọt vào thư viện của bản phát hành, backend hay crate khác.

const LOCKFILE: &str = include_str!("../../../Cargo.lock");
const THIS: &str = "duovault-vault-dev";

#[test]
fn no_workspace_crate_depends_on_the_dev_vault() {
    let packages: Vec<&str> = LOCKFILE.split("[[package]]").skip(1).collect();
    let is_this = |package: &str| package.contains(&format!("name = \"{THIS}\"\n"));
    assert_eq!(packages.iter().filter(|p| is_this(p)).count(), 1);
    for package in packages {
        assert!(
            is_this(package) || !package.contains(&format!(" \"{THIS}\"")),
            "unexpected dependency on the dev vault:{package}"
        );
    }
}
