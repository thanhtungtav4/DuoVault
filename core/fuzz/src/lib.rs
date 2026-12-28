//! Fake public candidate vectors only; no platform or real device access.
pub mod manifest;
pub mod parser;
pub mod rollback;
pub mod unseal;
use duovault_vault_crypto::backup::Backup;
use duovault_vault_crypto::grant::DeviceIdentity;
use duovault_vault_crypto::slots::{DeviceWrapKey, RecoveryKey};
use duovault_vault_crypto::vault::Vault;
use duovault_vault_crypto::{ContainerId, ContainerKind, DeviceId, Scope};
use serde_json::Value;
use std::sync::OnceLock;

pub fn hex(value: &Value) -> Vec<u8> {
    let text = value.as_str().expect("fixture hex");
    assert!(text.len().is_multiple_of(2));
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).expect("fixture hex digit"))
        .collect()
}
pub fn num(value: &Value) -> u64 {
    value.as_u64().expect("fixture integer")
}
pub fn space(epoch: u64) -> Scope {
    Scope::new(
        ContainerKind::Space,
        ContainerId::new([7; 16]).expect("synthetic fixture or oracle invariant"),
        epoch,
    )
    .expect("synthetic fixture or oracle invariant")
}
pub fn vault_scope() -> Scope {
    Scope::new(
        ContainerKind::Vault,
        ContainerId::new([9; 16]).expect("synthetic fixture or oracle invariant"),
        1,
    )
    .expect("synthetic fixture or oracle invariant")
}

pub struct Fixture {
    pub raw: Value,
    pub owner: DeviceIdentity,
    pub wrap: DeviceWrapKey,
    pub recovery: RecoveryKey,
    pub vault: Vault,
}
impl Fixture {
    pub fn sealed(&self, name: &str) -> Vec<u8> {
        hex(&sealed_case(&self.raw, name)["sealed"])
    }
}
fn sealed_case<'a>(raw: &'a Value, name: &str) -> &'a Value {
    raw["sealed"]
        .as_array()
        .expect("synthetic fixture or oracle invariant")
        .iter()
        .find(|x| x["name"] == name)
        .expect("fixture case")
}
pub fn fixture() -> &'static Fixture {
    static FIXTURE: OnceLock<Fixture> = OnceLock::new();
    FIXTURE.get_or_init(|| {
        let raw: Value =
            serde_json::from_str(include_str!("../../test-vectors/vault-crypto-v1.json"))
                .expect("synthetic fixture or oracle invariant");
        let wrap = DeviceWrapKey::from_hardware(
            DeviceId::new(
                hex(&raw["devices"][0]["id"])
                    .try_into()
                    .expect("synthetic fixture or oracle invariant"),
            )
            .expect("synthetic fixture or oracle invariant"),
            &hex(&sealed_case(&raw, "device_slot")["key"]),
        )
        .expect("synthetic fixture or oracle invariant");
        let owner =
            DeviceIdentity::open(&hex(&sealed_case(&raw, "device_identity")["sealed"]), &wrap)
                .expect("synthetic fixture or oracle invariant");
        assert_eq!(owner.public().to_bytes(), hex(&raw["devices"][0]["public"]));
        let recovery = RecoveryKey::from_display(
            raw["recovery"]["display"]
                .as_str()
                .expect("synthetic fixture or oracle invariant"),
        )
        .expect("synthetic fixture or oracle invariant");
        let backup = hex(&raw["backup"]["head"]);
        let vault = Backup::read(&backup, vault_scope().id())
            .expect("synthetic fixture or oracle invariant")
            .open_with_recovery_key(&recovery, 0)
            .expect("synthetic fixture or oracle invariant");
        Fixture {
            raw,
            owner,
            wrap,
            recovery,
            vault,
        }
    })
}

/// Stable host seed replay and libFuzzer wrappers call the same functions.
/// Each seed is the fake vector input or a finite graph encoding.
pub fn seed_cases() -> Vec<(&'static str, &'static str, Vec<u8>)> {
    let f = fixture();
    let v = &f.raw;
    fn tagged(tag: u8, value: &Value) -> Vec<u8> {
        let mut data = vec![tag];
        data.extend(hex(value));
        data
    }
    let mut cases = vec![
        ("parser", "anchor", tagged(0, &v["anchor"])),
        ("parser", "identity", tagged(1, &v["devices"][0]["public"])),
        ("parser", "terms", tagged(2, &v["transfer"]["terms"])),
        ("parser", "backup", tagged(4, &v["backup"]["head"])),
        ("parser", "offer", tagged(5, &v["transfer"]["offer"])),
        (
            "parser",
            "recovery_text",
            [
                b"\x03".as_slice(),
                v["recovery"]["display"]
                    .as_str()
                    .expect("synthetic fixture or oracle invariant")
                    .as_bytes(),
            ]
            .concat(),
        ),
        (
            "unseal",
            "recovery",
            [b"\x00".as_slice(), &f.sealed("recovery_slot")].concat(),
        ),
        (
            "unseal",
            "device",
            [b"\x01".as_slice(), &f.sealed("device_slot")].concat(),
        ),
        (
            "unseal",
            "device_identity",
            [b"\x02".as_slice(), &f.sealed("device_identity")].concat(),
        ),
        ("unseal", "backup", tagged(3, &v["backup"]["head"])),
        ("unseal", "password", tagged(4, &v["password"]["slot"])),
        ("unseal", "object", tagged(5, &v["vault_object"])),
        ("unseal", "wrapped_file", vec![0x86]),
        ("unseal", "metadata", vec![0x87]),
        (
            "manifest",
            "signed_0",
            tagged(0, &v["manifests"][0]["manifest"]),
        ),
        (
            "manifest",
            "signed_1",
            tagged(0, &v["manifests"][1]["manifest"]),
        ),
        ("manifest", "structured", vec![1, 5, 8]),
        ("manifest", "duplicate", vec![3]),
    ];
    for (name, data) in [
        ("first", vec![4, 0, 0]),
        ("advance", vec![0, 1, 0]),
        ("replay", vec![1, 1, 0]),
        ("rollback", vec![1, 0, 0]),
        ("fork", vec![1, 3, 0]),
        ("gap", vec![0, 2, 0]),
        ("through_link", vec![0, 2, 0, 1]),
        ("wrong_scope", vec![0, 1, 2]),
        ("epoch_floor", vec![0, 1, 1]),
        ("unanchored_link", vec![4, 2, 0, 1]),
    ] {
        cases.push(("rollback", name, data));
    }
    cases
}
pub fn run_target(target: &str, data: &[u8]) {
    match target {
        "parser" => parser::run(data),
        "unseal" => unseal::run(data),
        "manifest" => manifest::run(data),
        "rollback" => rollback::run(data),
        _ => panic!("unknown synthetic target"),
    }
}

/// Only assert rejection for an exact one-bit edit of a known authenticated fake
/// vector. General arbitrary bytes may be another valid encoding.
pub fn check_auth_edit<T>(
    result: &Result<T, duovault_vault_crypto::Error>,
    input: &[u8],
    valid: &[u8],
) {
    if input == valid {
        assert!(result.is_ok(), "valid fake fixture rejected");
    } else if input.len() == valid.len()
        && input.iter().zip(valid).try_fold(0u32, |count, (&a, &b)| {
            let next = count + (a ^ b).count_ones();
            (next <= 1).then_some(next)
        }) == Some(1)
    {
        assert!(
            result.is_err(),
            "one-bit change to authenticated fake fixture accepted"
        );
    }
}
