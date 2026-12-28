//! Prototype trước G2 không được lọt vào bản di động hay backend. Kiểm trên
//! `Cargo.lock` như `core/server-digest/tests/mobile_boundary.rs`.

const LOCKFILE: &str = include_str!("../../../Cargo.lock");
const THIS: &str = "duovault-vault-crypto";
/// Hai crate này cũng là prototype và có cùng loại kiểm tra trong `tests/boundary.rs`.
const PROTOTYPES: [&str; 2] = [
    "name = \"duovault-vault-store\"\n",
    "name = \"duovault-vault-dev\"\n",
];

#[test]
fn only_other_prototypes_depend_on_the_prototype() {
    let packages: Vec<&str> = LOCKFILE.split("[[package]]").skip(1).collect();
    let is_this = |package: &str| package.contains(&format!("name = \"{THIS}\"\n"));
    assert_eq!(packages.iter().filter(|p| is_this(p)).count(), 1);
    for package in packages {
        assert!(
            is_this(package)
                || PROTOTYPES.iter().any(|name| package.contains(name))
                || !package.contains(&format!(" \"{THIS}\"")),
            "unexpected dependency on the prototype:{package}"
        );
    }
}
