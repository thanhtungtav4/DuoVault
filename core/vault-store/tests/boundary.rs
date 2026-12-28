//! Prototype trước G2 không được lọt vào bản di động hay backend.

const LOCKFILE: &str = include_str!("../../../Cargo.lock");
const THIS: &str = "duovault-vault-store";
/// Két thử trên simulator cũng là prototype và có cùng loại kiểm tra.
const DEV_VAULT: &str = "name = \"duovault-vault-dev\"\n";

#[test]
fn only_the_dev_vault_depends_on_the_prototype() {
    let packages: Vec<&str> = LOCKFILE.split("[[package]]").skip(1).collect();
    let is_this = |package: &str| package.contains(&format!("name = \"{THIS}\"\n"));
    assert_eq!(packages.iter().filter(|p| is_this(p)).count(), 1);
    for package in packages {
        assert!(
            is_this(package)
                || package.contains(DEV_VAULT)
                || !package.contains(&format!(" \"{THIS}\"")),
            "unexpected dependency on the prototype:{package}"
        );
    }
}
