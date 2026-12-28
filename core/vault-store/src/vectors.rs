//! Đối chiếu tệp `keys` với `core/test-vectors/vault-store-v1.json`, do một bản cài
//! đặt Python độc lập sinh ra. Cùng bộ này chạy trên máy, iOS và Android.

use duovault_vault_crypto::file::{ContentKind, FileContext};
use duovault_vault_crypto::keys::ContainerKey;
use duovault_vault_crypto::slots::{DeviceWrapKey, RecoveryKey, open_with_password};
use duovault_vault_crypto::{DeviceId, FileId};
use serde_json::Value;

use crate::ring::KeyRing;

fn hex(value: &Value) -> Vec<u8> {
    let text = value.as_str().expect("chuỗi hex");
    assert!(text.len().is_multiple_of(2));
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

fn id(value: &Value) -> [u8; 16] {
    hex(value).try_into().unwrap()
}

/// Từng khe của chuỗi byte do Python ghép mở ra cùng một khóa két, và khóa đó mở
/// được siêu dữ liệu.
#[test]
fn key_rings_match() {
    let all: Value =
        serde_json::from_str(include_str!("../../test-vectors/vault-store-v1.json")).unwrap();
    let text = |name: &str| all[name].as_str().unwrap();
    let recovery = RecoveryKey::from_display(text("recovery")).unwrap();
    let device = DeviceWrapKey::from_hardware(
        DeviceId::new(id(&all["device_id"])).unwrap(),
        &hex(&all["device_wrap_key"]),
    )
    .unwrap();
    let rings = all["key_rings"].as_array().unwrap();
    assert_eq!(rings.len(), 2);
    for case in rings {
        let bytes = hex(&case["ring"]);
        let ring = KeyRing::decode(&bytes).unwrap();
        assert_eq!(ring.encode(), bytes, "{}", case["name"]);
        let scope = ring.scope;
        assert_eq!(hex(&all["vault_scope"])[1..17], *scope.id().as_bytes());
        assert_eq!(hex(&all["vault_scope"])[17..], scope.epoch().to_be_bytes());
        let versions = [&ring.device, &ring.password, &ring.recovery].map(|slot| slot.version);
        assert_eq!(serde_json::json!(versions), case["versions"]);

        let opens = |key: &ContainerKey| {
            let file = FileContext {
                scope,
                file: FileId::new(id(&all["file_id"])).unwrap(),
                object_version: 1,
                kind: ContentKind::Original,
            };
            let metadata = key.unwrap_metadata_key(&ring.metadata_key).unwrap();
            let plain = metadata.open(&file, &hex(&all["metadata"])).unwrap();
            assert_eq!(*plain, hex(&all["metadata_plaintext"]));
        };
        let (password, slot) = (text("password"), &ring.password);
        opens(&open_with_password(&slot.sealed, password, scope, slot.version).unwrap());
        let slot = &ring.recovery;
        opens(
            &recovery
                .open_vault_key(&slot.sealed, scope, slot.version)
                .unwrap(),
        );
        if case["name"] == "device_slot_removed" {
            assert!(ring.device.sealed.is_empty());
        } else {
            opens(&device.open_vault_key(&ring.device.sealed, scope).unwrap());
        }
    }
}
