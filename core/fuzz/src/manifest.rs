use super::{check_auth_edit, fixture, hex, space};
use duovault_vault_crypto::manifest::{Change, Manifest, SignedHead, Trust};

pub fn run(input: &[u8]) {
    let Some((&tag, bytes)) = input.split_first() else {
        return;
    };
    let f = fixture();
    let scope = space(3);
    if tag % 2 == 0 {
        let _ = SignedHead::verify(bytes, |_| Some(f.owner.public()));
        if let Some(head) = Manifest::head_bytes(bytes) {
            let _ = SignedHead::verify(head, |_| Some(f.owner.public()));
        }
        let result = Manifest::open(bytes, &scope, None, &[], |_| Some(f.owner.public()));
        for seed in f.raw["manifests"]
            .as_array()
            .expect("synthetic fixture or oracle invariant")
        {
            check_auth_edit(&result, bytes, &hex(&seed["manifest"]));
        }
        if let Ok((m, a, t)) = result {
            assert_eq!(t, Trust::FirstSeen);
            assert_eq!(a.sequence(), m.head().sequence);
            assert!(a.scope().same_container(&scope));
            assert!(a.scope().epoch() >= scope.epoch());
        }
    } else {
        let seed = hex(&f.raw["manifests"][0]["manifest"]);
        let (m, _, _) = Manifest::open(&seed, &scope, None, &[], |_| Some(f.owner.public()))
            .expect("synthetic fixture or oracle invariant");
        let mut entries = m.entries().to_vec();
        // Construct signed structured candidates separately so mutations reach entry
        // validation without bypassing the actual signature checks.
        for (i, &byte) in bytes.iter().take(16).enumerate() {
            if entries.is_empty() {
                break;
            }
            let n = i % entries.len();
            let e = &mut entries[n];
            match byte % 5 {
                0 => e.digest.encrypted_len = u64::from(byte),
                1 => e.wrapped_key.push(byte),
                2 => e.sealed_metadata.push(byte),
                3 => e.sealed_metadata.clear(),
                _ => e.digest.encrypted_sha256[i % 32] ^= byte,
            }
        }
        let duplicate = tag & 2 != 0 && !entries.is_empty();
        if duplicate {
            entries.push(entries[0].clone());
        }
        let h = m.head();
        let change = Change {
            scope,
            policy_version: h.policy_version,
            membership_version: h.membership_version,
            created_at: h.created_at,
        };
        let result = Manifest::sign(&f.owner, None, change, entries);
        if duplicate {
            assert!(result.is_err());
        }
        if let Ok(signed) = result {
            let (opened, a, t) =
                Manifest::open(&signed, &scope, None, &[], |_| Some(f.owner.public()))
                    .expect("synthetic fixture or oracle invariant");
            assert_eq!(t, Trust::FirstSeen);
            assert_eq!(a.sequence(), 1);
            assert_eq!(
                Manifest::sign(&f.owner, None, change, opened.entries().to_vec())
                    .expect("synthetic fixture or oracle invariant"),
                signed
            );
        }
    }
}
