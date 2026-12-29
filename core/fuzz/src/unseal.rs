use super::{check_auth_edit, fixture, hex, num, vault_scope};
use duovault_vault_crypto::{
    backup::Backup, file::EncryptedFile, grant::DeviceIdentity, slots::open_with_password,
};

pub fn run(input: &[u8]) {
    let Some((&tag, bytes)) = input.split_first() else {
        return;
    };
    let f = fixture();
    let scope = vault_scope();
    let entry = &f.vault.manifest.entries()[0];
    // The high-bit structured routes start from the actual valid vault entry.
    // Empty edits are positive seeds, then byte-pair edits exercise auth failures.
    let structured = if tag & 0x80 != 0 && tag % 8 >= 6 {
        let mut candidate = if tag % 8 == 6 {
            entry.wrapped_key.clone()
        } else {
            entry.sealed_metadata.clone()
        };
        for edit in bytes.chunks_exact(2).take(16) {
            let index = usize::from(edit[0]) % candidate.len();
            candidate[index] ^= edit[1];
        }
        Some(candidate)
    } else {
        None
    };
    let bytes = structured.as_deref().unwrap_or(bytes);
    match tag % 8 {
        0 => {
            let result = f.recovery.open_vault_key(bytes, scope, 4);
            check_auth_edit(&result, bytes, &f.sealed("recovery_slot"));
            if let Ok(k) = result {
                assert_eq!(k.scope(), scope);
            }
        }
        1 => {
            let result = f.wrap.open_vault_key(bytes, scope);
            check_auth_edit(&result, bytes, &f.sealed("device_slot"));
            if let Ok(k) = result {
                assert_eq!(k.scope(), scope);
            }
        }
        2 => {
            let result = DeviceIdentity::open(bytes, &f.wrap);
            check_auth_edit(&result, bytes, &f.sealed("device_identity"));
            if bytes == f.sealed("device_identity") {
                assert_eq!(
                    result
                        .expect("synthetic fixture or oracle invariant")
                        .public()
                        .to_bytes(),
                    f.owner.public().to_bytes()
                );
            }
        }
        3 => {
            let result = Backup::read(bytes, scope.id())
                .and_then(|b| b.open_with_recovery_key(&f.recovery, 0));
            check_auth_edit(&result, bytes, &hex(&f.raw["backup"]["head"]));
            if let Ok(v) = result {
                assert!(v.key.scope().same_container(&scope));
            }
        }
        4 => {
            let p = &f.raw["password"];
            let valid = hex(&p["slot"]);
            // Every header enters the real reader; do not fuzz expensive attacker-selected
            // Argon2 costs. Only the fixture's exact cost fields get its fake password.
            let bounded = bytes.get(..20) == valid.get(..20);
            let password = if bounded {
                p["password"]
                    .as_str()
                    .expect("synthetic fixture or oracle invariant")
            } else {
                ""
            };
            let result = open_with_password(bytes, password, scope, num(&p["slot_version"]));
            check_auth_edit(&result, bytes, &valid);
            if !bounded {
                assert!(result.is_err());
            }
        }
        5 => {
            let key = f
                .vault
                .key
                .unwrap_file_key(&entry.wrapped_key, &entry.file)
                .expect("synthetic fixture or oracle invariant");
            let result = EncryptedFile::open(bytes, &key, &entry.file).and_then(|mut file| {
                let mut out = [0u8; 32];
                let _ = file.read_at(0, &mut out)?;
                file.verify_all()
            });
            check_auth_edit(&result, bytes, &hex(&f.raw["vault_object"]));
        }
        6 => {
            let result = f.vault.key.unwrap_file_key(bytes, &entry.file);
            check_auth_edit(&result, bytes, &entry.wrapped_key);
        }
        _ => {
            let result = f.vault.metadata_key.open(&entry.file, bytes);
            check_auth_edit(&result, bytes, &entry.sealed_metadata);
            if bytes == entry.sealed_metadata {
                assert_eq!(
                    result
                        .expect("synthetic fixture or oracle invariant")
                        .as_slice(),
                    "ảnh giả.jpg".as_bytes()
                );
            }
        }
    }
}
