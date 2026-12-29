//! Bounded stable-host replay of shared, fake coverage-guided harness inputs.
//! This deliberately does not install or claim to run a coverage engine.
#[path = "../../fuzz/src/lib.rs"]
mod harness;

#[test]
fn replay_every_synthetic_seed_and_bounded_mutations() {
    let seeds = harness::seed_cases();
    assert_eq!(seeds.len(), 44);
    if let Some(directory) = std::env::var_os("DUETVAULT_REPLAY_CORPUS") {
        let path = std::path::PathBuf::from(directory);
        for (target, name, seed) in &seeds {
            assert_eq!(std::fs::read(path.join(target).join(name)).unwrap(), *seed);
        }
    }
    let mut count = 0;
    for (target, _, seed) in seeds {
        let mut flipped = seed.clone();
        let at = flipped.len().saturating_sub(1);
        flipped[at] ^= 1;
        let mut extended = seed.clone();
        extended.extend([0, 1]);
        for data in [
            &seed[..],
            &flipped[..],
            &seed[..seed.len() / 2],
            &extended[..],
        ] {
            harness::run_target(target, data);
            count += 1;
        }
    }
    assert_eq!(count, 176);
}

#[test]
fn finite_rollback_graph_exhaustive_through_two_links() {
    // 5 anchor states (including FirstSeen) × 4 signed heads × 3 scope floors
    // × (0 links + 4 one-link paths + 16 two-link paths). No unbounded search.
    let mut count = 0;
    for anchor in 0..5 {
        for head in 0..4 {
            for scope in 0..3 {
                harness::run_target("rollback", &[anchor, head, scope]);
                count += 1;
                for first in 0..4 {
                    harness::run_target("rollback", &[anchor, head, scope, first]);
                    count += 1;
                    for second in 0..4 {
                        harness::run_target("rollback", &[anchor, head, scope, first, second]);
                        count += 1;
                    }
                }
            }
        }
    }
    assert_eq!(count, 1260);
}
