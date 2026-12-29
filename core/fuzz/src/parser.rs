use super::{fixture, hex, num, vault_scope};
use duovault_vault_crypto::{
    backup::Backup, grant::DevicePublicKeys, manifest::Anchor, pairing::SourcePairing,
    slots::RecoveryKey, transfer::Terms,
};

pub fn run(input: &[u8]) {
    let Some((&tag, bytes)) = input.split_first() else {
        return;
    };
    match tag % 6 {
        0 => {
            if let Ok(value) = Anchor::from_bytes(bytes) {
                assert_eq!(value.to_bytes(), bytes);
            }
        }
        1 => {
            if let Ok(value) = DevicePublicKeys::from_bytes(bytes) {
                assert_eq!(value.to_bytes(), bytes);
            }
        }
        2 => {
            if let Ok(value) = Terms::from_bytes(bytes) {
                assert_eq!(value.to_bytes(), bytes);
            }
        }
        3 => {
            if let Ok(text) = std::str::from_utf8(bytes)
                && let Ok(value) = RecoveryKey::from_display(text)
            {
                let canonical = value.to_display();
                assert_eq!(
                    RecoveryKey::from_display(&canonical)
                        .expect("canonical recovery representation")
                        .to_display(),
                    canonical
                );
            }
        }
        4 => {
            if let Ok(value) = Backup::read(bytes, vault_scope().id()) {
                assert!(value.version() > 0);
            }
        }
        _ => {
            let f = fixture();
            let t = &f.raw["transfer"];
            let valid = hex(&t["offer"]);
            let result = SourcePairing::scan(&hex(&t["qr"]), bytes, num(&t["expires_at"]) - 1);
            if bytes == valid {
                assert!(result.is_ok());
            }
        }
    }
}
