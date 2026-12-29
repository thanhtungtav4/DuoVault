use super::{fixture, hex, space};
use duovault_vault_crypto::manifest::{Anchor, Change, Manifest, SignedHead, Trust};
use duovault_vault_crypto::{ContainerId, ContainerKind, Error, Scope};
use std::sync::OnceLock;

struct Chain {
    bytes: [Vec<u8>; 4],
    anchors: [Anchor; 4],
    heads: [SignedHead; 4],
}
fn chain() -> &'static Chain {
    static CHAIN: OnceLock<Chain> = OnceLock::new();
    CHAIN.get_or_init(|| {
        let f = fixture();
        let scope = space(3);
        let open = |b: &[u8]| {
            Manifest::open(b, &scope, None, &[], |_| Some(f.owner.public()))
                .expect("synthetic fixture or oracle invariant")
        };
        let first = hex(&f.raw["manifests"][0]["manifest"]);
        let second = hex(&f.raw["manifests"][1]["manifest"]);
        let (_, a0, _) = open(&first);
        let (m1, a1, _) = open(&second);
        let h = m1.head();
        let c = Change {
            scope,
            policy_version: h.policy_version,
            membership_version: h.membership_version,
            created_at: h.created_at + 1,
        };
        let third = Manifest::sign(&f.owner, Some(&a1), c, vec![])
            .expect("synthetic fixture or oracle invariant");
        let fork = Manifest::sign(&f.owner, Some(&a0), c, vec![])
            .expect("synthetic fixture or oracle invariant");
        let (_, a2, _) = open(&third);
        let (_, a3, _) = open(&fork);
        assert_ne!(a1.head_hash(), a3.head_hash());
        let bytes = [first, second, third, fork];
        let heads = std::array::from_fn(|i| {
            SignedHead::verify(
                Manifest::head_bytes(&bytes[i]).expect("synthetic fixture or oracle invariant"),
                |_| Some(f.owner.public()),
            )
            .expect("synthetic fixture or oracle invariant")
        });
        Chain {
            bytes,
            anchors: [a0, a1, a2, a3],
            heads,
        }
    })
}
// Independent finite graph oracle: vertices are two vector heads + valid successor/fork.
const SEQ: [u8; 4] = [1, 2, 3, 2];
const PARENT: [Option<usize>; 4] = [None, Some(0), Some(1), Some(0)];
fn advance(a: usize, n: usize) -> Result<usize, Error> {
    if SEQ[n] < SEQ[a] {
        Err(Error::RolledBack)
    } else if SEQ[n] == SEQ[a] {
        if a == n { Ok(a) } else { Err(Error::Forked) }
    } else if SEQ[n] - SEQ[a] > 1 {
        Err(Error::MissingLinks)
    } else if PARENT[n] != Some(a) {
        Err(Error::Forked)
    } else {
        Ok(n)
    }
}
pub fn run(data: &[u8]) {
    if data.len() < 3 {
        return;
    }
    let f = fixture();
    let c = chain();
    let a = usize::from(data[0] % 5);
    let n = usize::from(data[1] % 4);
    let mode = data[2] % 3;
    let anchor = c.anchors.get(a);
    let ids: Vec<usize> = data[3..]
        .iter()
        .take(4)
        .map(|x| usize::from(x % 4))
        .collect();
    let links: Vec<_> = ids.iter().map(|&i| c.heads[i].clone()).collect();
    let scope = match mode {
        0 => space(3),
        1 => space(4),
        _ => Scope::new(
            ContainerKind::Space,
            ContainerId::new([8; 16]).expect("synthetic fixture or oracle invariant"),
            3,
        )
        .expect("synthetic fixture or oracle invariant"),
    };
    let expected = match mode {
        1 => Err(Error::RolledBack),
        2 => Err(Error::ContextMismatch),
        _ => {
            if a == 4 {
                if ids.is_empty() {
                    Ok((n, Trust::FirstSeen))
                } else {
                    Err(Error::ContextMismatch)
                }
            } else {
                ids.iter()
                    .chain(std::iter::once(&n))
                    .try_fold(a, |cur, &next| advance(cur, next))
                    .map(|i| (i, Trust::Anchored))
            }
        }
    };
    let actual = Manifest::open(&c.bytes[n], &scope, anchor, &links, |_| {
        Some(f.owner.public())
    })
    .map(|(_, next, trust)| (next, trust));
    match expected {
        Ok((i, t)) => {
            let (new, trust) = actual.expect("synthetic fixture or oracle invariant");
            assert_eq!(new, c.anchors[i]);
            assert_eq!(trust, t);
        }
        Err(e) => assert_eq!(actual.expect_err("synthetic oracle required rejection"), e),
    }
}
