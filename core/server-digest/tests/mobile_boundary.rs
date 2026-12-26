//! Hàm băm có khóa của server không được lọt vào thư viện hay binding di động
//! (ADR-0014, Q6).
//!
//! Kiểm trên `Cargo.lock` thay vì trên một bản build: lockfile chứa phụ thuộc
//! của mọi nền tảng, mọi feature và cả dev-dependency, nên không có trong bao
//! đóng ở đây thì không thể có trong bất kỳ bản iOS/Android nào. CI chạy
//! `--locked` nên lockfile luôn khớp manifest.

use std::collections::{BTreeMap, BTreeSet};

const LOCKFILE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../Cargo.lock");
const SERVER_ONLY: &str = "duovault-server-digest";

/// Tên crate → tên các phụ thuộc trực tiếp; gộp mọi phiên bản cùng tên.
fn dependency_graph() -> BTreeMap<String, BTreeSet<String>> {
    let text = std::fs::read_to_string(LOCKFILE).expect("workspace lockfile");
    let mut graph = BTreeMap::<String, BTreeSet<String>>::new();
    for package in text.split("[[package]]").skip(1) {
        let name = package
            .lines()
            .find_map(|line| line.strip_prefix("name = \"")?.strip_suffix('"'))
            .expect("every package has a name");
        // Mỗi phụ thuộc là một dòng ` "tên"` hoặc ` "tên phiên-bản"`.
        let dependencies = package.lines().filter_map(|line| {
            let entry = line.strip_prefix(" \"")?.strip_suffix("\",")?;
            entry.split(' ').next().map(str::to_owned)
        });
        graph
            .entry(name.to_owned())
            .or_default()
            .extend(dependencies);
    }
    graph
}

fn closure(graph: &BTreeMap<String, BTreeSet<String>>, root: &str) -> BTreeSet<String> {
    assert!(graph.contains_key(root), "{root} is not in Cargo.lock");
    let mut seen = BTreeSet::new();
    let mut pending = vec![root.to_owned()];
    while let Some(name) = pending.pop() {
        if seen.insert(name.clone()) {
            pending.extend(graph[&name].iter().cloned());
        }
    }
    seen
}

#[test]
fn mobile_core_cannot_reach_the_server_digest() {
    let graph = dependency_graph();
    for root in ["duovault-core", "uniffi-bindgen"] {
        let reachable = closure(&graph, root);
        // Chứng tỏ bộ đọc lockfile thật sự đi qua phụ thuộc gián tiếp.
        assert!(reachable.contains("uniffi_core"), "{root}");
        for forbidden in [SERVER_ONLY, "hmac", "sha2"] {
            assert!(!reachable.contains(forbidden), "{root} reaches {forbidden}");
        }
    }
}

#[test]
fn server_digest_exports_nothing_through_uniffi() {
    let reachable = closure(&dependency_graph(), SERVER_ONLY);
    assert!(reachable.contains("hmac") && reachable.contains("sha2"));
    assert!(!reachable.iter().any(|name| name.starts_with("uniffi")));
}
