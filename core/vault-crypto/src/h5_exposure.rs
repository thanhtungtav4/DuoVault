//! Synthetic H5 exposure controls. Only real candidate APIs are exercised.
#![allow(clippy::unwrap_used)]
use crate::file::{
    ChunkSize, ContentKind, ContentSuite, EncryptedFile, FileContext, FileEncryptor, rotation,
};
use crate::grant::DeviceIdentity;
use crate::keys::{ContainerKey, FileKey};
use crate::manifest::{Anchor, Change, Entry, Manifest};
use crate::slots::{
    DeviceWrapKey, PasswordCost, RecoveryKey, open_with_password, seal_with_password,
};
use crate::vault::VaultSource;
use crate::{ContainerId, ContainerKind, DeviceId, FileId, Scope};

pub(crate) const PLAIN: &[u8] = b"synthetic content for H5 exposure boundaries";
pub(crate) const META: &[u8] = b"synthetic metadata";
pub(crate) const NOW: u64 = 1000;
pub(crate) fn scope(kind: ContainerKind, id: u8, epoch: u64) -> Scope {
    Scope::new(kind, ContainerId::new([id; 16]).unwrap(), epoch).unwrap()
}
pub(crate) fn device(n: u8) -> DeviceId {
    DeviceId::new([n; 16]).unwrap()
}
pub(crate) fn context(scope: Scope, file: u8, kind: ContentKind) -> FileContext {
    FileContext {
        scope,
        file: FileId::new([file; 16]).unwrap(),
        object_version: 1,
        kind,
    }
}

pub(crate) struct Object {
    pub(crate) entry: Entry,
    pub(crate) bytes: Vec<u8>,
    pub(crate) dek: FileKey,
}
pub(crate) struct Fixture {
    pub(crate) key: ContainerKey,
    pub(crate) identity: DeviceIdentity,
    pub(crate) wrapped_meta: Vec<u8>,
    pub(crate) manifest: Vec<u8>,
    pub(crate) anchor: Anchor,
    pub(crate) objects: Vec<Object>,
}
impl Fixture {
    pub(crate) fn new(scope: Scope, suite: ContentSuite) -> Self {
        let key = ContainerKey::generate(scope).unwrap();
        let identity = DeviceIdentity::generate(device(9)).unwrap();
        let (metadata, wrapped_meta) = key.create_metadata_key().unwrap();
        let mut objects = Vec::new();
        for (id, kind) in [
            (1, ContentKind::Original),
            (2, ContentKind::Thumbnail),
            (3, ContentKind::Optimized),
        ] {
            let file = context(scope, id, kind);
            let (mut encryptor, dek) = FileEncryptor::create(
                file,
                suite,
                ChunkSize::KiB64,
                PLAIN.len() as u64,
                Vec::new(),
            )
            .unwrap();
            encryptor.write(PLAIN).unwrap();
            let (digest, bytes) = encryptor.finish().unwrap();
            let entry = Entry {
                file,
                digest,
                wrapped_key: key.wrap_file_key(&dek, &file).unwrap(),
                sealed_metadata: metadata.seal(&file, META).unwrap(),
            };
            objects.push(Object { entry, bytes, dek });
        }
        let manifest = Manifest::sign(
            &identity,
            None,
            Change {
                scope,
                policy_version: 1,
                membership_version: 1,
                created_at: NOW,
            },
            objects.iter().map(|o| o.entry.clone()).collect(),
        )
        .unwrap();
        let (_, anchor, _) =
            Manifest::open(&manifest, &scope, None, &[], |_| Some(identity.public())).unwrap();
        Self {
            key,
            identity,
            wrapped_meta,
            manifest,
            anchor,
            objects,
        }
    }
    pub(crate) fn source(&self) -> VaultSource<'_> {
        VaultSource {
            key: &self.key,
            wrapped_metadata_key: &self.wrapped_meta,
            manifest: &self.manifest,
            signer: self.identity.public(),
            anchor: &self.anchor,
        }
    }
    pub(crate) fn prove_opens(&self, key: &ContainerKey) {
        let metadata = key.unwrap_metadata_key(&self.wrapped_meta).unwrap();
        for o in &self.objects {
            let dek = key
                .unwrap_file_key(&o.entry.wrapped_key, &o.entry.file)
                .unwrap();
            assert!(dek.expose() == o.dek.expose());
            assert!(reads(&o.bytes, &dek, &o.entry.file));
            assert_eq!(
                metadata
                    .open(&o.entry.file, &o.entry.sealed_metadata)
                    .unwrap()
                    .as_slice(),
                META
            );
        }
    }
    pub(crate) fn prove_other_material_denied(&self, material: &[u8; 32]) {
        // Attacker can pick correct destination Scope; don't rely on a label mismatch.
        let relabeled = ContainerKey::from_slice(self.key.scope(), material).unwrap();
        assert!(relabeled.unwrap_metadata_key(&self.wrapped_meta).is_err());
        for o in &self.objects {
            assert!(
                relabeled
                    .unwrap_file_key(&o.entry.wrapped_key, &o.entry.file)
                    .is_err()
            );
        }
    }
}
pub(crate) fn reads(bytes: &[u8], key: &FileKey, file: &FileContext) -> bool {
    let Ok(mut opened) = EncryptedFile::open(bytes, key, file) else {
        return false;
    };
    let mut plain = vec![0u8; PLAIN.len()];
    opened
        .read_at(0, &mut plain)
        .is_ok_and(|n| n == PLAIN.len())
        && plain == PLAIN
        && opened.verify_all().is_ok()
}

#[test]
fn h5_space_epoch_and_dek_matrix() {
    use ContainerKind::{Space, Vault};
    for suite in [ContentSuite::Aes256Gcm, ContentSuite::XChaCha20Poly1305] {
        let fixtures = [
            Fixture::new(scope(Space, 1, 1), suite),
            Fixture::new(scope(Space, 1, 2), suite),
            Fixture::new(scope(Space, 1, 3), suite),
            Fixture::new(scope(Space, 2, 2), suite),
            Fixture::new(scope(Vault, 3, 1), suite),
            Fixture::new(scope(Vault, 4, 1), suite),
        ];
        for (src, exposed) in fixtures.iter().enumerate() {
            let raw = exposed.key.expose();
            let reconstructed = ContainerKey::from_slice(exposed.key.scope(), raw).unwrap();
            for (dst, target) in fixtures.iter().enumerate() {
                if src == dst {
                    target.prove_opens(&reconstructed);
                } else {
                    target.prove_other_material_denied(raw);
                }
                for (si, object) in exposed.objects.iter().enumerate() {
                    // Raw DEK possession, not the ability to obtain a wrapper.
                    let dek = FileKey::fixed(*object.dek.expose());
                    for (di, cipher) in target.objects.iter().enumerate() {
                        assert_eq!(
                            reads(&cipher.bytes, &dek, &cipher.entry.file),
                            src == dst && si == di,
                            "DEK scope {src}/{dst} file {si}/{di}"
                        );
                    }
                }
            }
        }
    }
}

#[test]
fn h5_rewrap_only_keeps_captured_dek_readable_rotation_does_not() {
    use ContainerKind::Vault;
    for suite in [ContentSuite::Aes256Gcm, ContentSuite::XChaCha20Poly1305] {
        let old = Fixture::new(scope(Vault, 5, 1), suite);
        let object = &old.objects[0];
        let captured = ContainerKey::from_slice(old.key.scope(), old.key.expose()).unwrap();
        let captured_dek = captured
            .unwrap_file_key(&object.entry.wrapped_key, &object.entry.file)
            .unwrap();
        let fresh_wrapper = ContainerKey::generate(old.key.scope()).unwrap();
        let rewrapped = fresh_wrapper
            .wrap_file_key(&captured_dek, &object.entry.file)
            .unwrap();
        assert!(
            captured
                .unwrap_file_key(&rewrapped, &object.entry.file)
                .is_err()
        );
        assert!(reads(
            &object.bytes,
            &fresh_wrapper
                .unwrap_file_key(&rewrapped, &object.entry.file)
                .unwrap(),
            &object.entry.file
        ));
        assert!(reads(&object.bytes, &captured_dek, &object.entry.file));
        let next_scope = scope(Vault, 5, 2);
        let fresh = ContainerKey::generate(next_scope).unwrap();
        let destination = rotation::RotationDestination {
            context: context(next_scope, 8, ContentKind::Original),
            suite,
            chunk: ChunkSize::KiB64,
        };
        let stage = rotation::reencrypt(
            object.bytes.as_slice(),
            object.entry.digest,
            &object.entry.file,
            &captured_dek,
            &destination,
            Vec::new(),
        )
        .unwrap();
        assert!(reads(&stage.writer, &stage.key, &destination.context));
        assert!(!reads(&stage.writer, &captured_dek, &destination.context));
        assert!(!reads(&object.bytes, &stage.key, &object.entry.file));
        let wrapped = fresh
            .wrap_file_key(&stage.key, &destination.context)
            .unwrap();
        let relabeled = ContainerKey::from_slice(next_scope, captured.expose()).unwrap();
        assert!(
            relabeled
                .unwrap_file_key(&wrapped, &destination.context)
                .is_err()
        );
        assert!(reads(
            &stage.writer,
            &fresh
                .unwrap_file_key(&wrapped, &destination.context)
                .unwrap(),
            &destination.context
        ));
        // Captured bytes still decrypt even after successful rotation. No remote erasure claim.
        assert!(reads(&object.bytes, &captured_dek, &object.entry.file));
    }
}

#[test]
fn h5_password_recovery_and_hardware_wrappers_actual_slots() {
    use ContainerKind::Vault;
    const OLD: &str = "synthetic password before";
    const NEW: &str = "synthetic password after";
    let old = Fixture::new(scope(Vault, 6, 1), ContentSuite::Aes256Gcm);
    let next = Fixture::new(scope(Vault, 6, 2), ContentSuite::Aes256Gcm);
    let other = Fixture::new(scope(Vault, 7, 1), ContentSuite::Aes256Gcm);
    let reused = Fixture::new(scope(Vault, 8, 1), ContentSuite::Aes256Gcm);
    let pwd_old = seal_with_password(&old.key, OLD, PasswordCost::MINIMUM, 1).unwrap();
    let pwd_rewrap = seal_with_password(&old.key, NEW, PasswordCost::MINIMUM, 2).unwrap();
    let pwd_next = seal_with_password(&next.key, NEW, PasswordCost::MINIMUM, 3).unwrap();
    let pwd_other = seal_with_password(&other.key, NEW, PasswordCost::MINIMUM, 1).unwrap();
    let pwd_reused = seal_with_password(&reused.key, OLD, PasswordCost::MINIMUM, 1).unwrap();
    let stolen = open_with_password(&pwd_old, OLD, old.key.scope(), 1).unwrap();
    old.prove_opens(&stolen);
    old.prove_opens(&open_with_password(&pwd_rewrap, NEW, old.key.scope(), 2).unwrap());
    assert!(open_with_password(&pwd_rewrap, OLD, old.key.scope(), 2).is_err());
    assert!(open_with_password(&pwd_next, OLD, next.key.scope(), 3).is_err());
    assert!(open_with_password(&pwd_other, OLD, other.key.scope(), 1).is_err());
    reused.prove_opens(&open_with_password(&pwd_reused, OLD, reused.key.scope(), 1).unwrap());
    // Old snapshot remains decryptable following mere credential rotation.
    old.prove_opens(&stolen);
    next.prove_other_material_denied(stolen.expose());
    other.prove_other_material_denied(stolen.expose());
    let recovery = RecoveryKey::generate().unwrap();
    let replacement = RecoveryKey::generate().unwrap();
    let exposed = RecoveryKey::from_display(&recovery.to_display()).unwrap();
    let recovery_old = recovery.seal_vault_key(&old.key, 1).unwrap();
    let recovery_new = replacement.seal_vault_key(&next.key, 2).unwrap();
    let recovery_other = replacement.seal_vault_key(&other.key, 1).unwrap();
    let recovery_reused = recovery.seal_vault_key(&reused.key, 1).unwrap();
    old.prove_opens(
        &exposed
            .open_vault_key(&recovery_old, old.key.scope(), 1)
            .unwrap(),
    );
    assert!(
        exposed
            .open_vault_key(&recovery_new, next.key.scope(), 2)
            .is_err()
    );
    assert!(
        exposed
            .open_vault_key(&recovery_other, other.key.scope(), 1)
            .is_err()
    );
    reused.prove_opens(
        &exposed
            .open_vault_key(&recovery_reused, reused.key.scope(), 1)
            .unwrap(),
    );
    next.prove_opens(
        &replacement
            .open_vault_key(&recovery_new, next.key.scope(), 2)
            .unwrap(),
    );
    let wrap = DeviceWrapKey::generate(device(9)).unwrap();
    let fresh_wrap = DeviceWrapKey::generate(device(9)).unwrap();
    let exposed_wrap = DeviceWrapKey::from_hardware(device(9), wrap.expose_for_hardware()).unwrap();
    let old_identity = old.identity.seal(&wrap).unwrap();
    let next_identity = next.identity.seal(&fresh_wrap).unwrap();
    assert_eq!(
        DeviceIdentity::open(&old_identity, &exposed_wrap)
            .unwrap()
            .public(),
        old.identity.public()
    );
    assert!(DeviceIdentity::open(&next_identity, &exposed_wrap).is_err());
    old.prove_opens(
        &exposed_wrap
            .open_vault_key(&wrap.seal_vault_key(&old.key).unwrap(), old.key.scope())
            .unwrap(),
    );
    reused.prove_opens(
        &exposed_wrap
            .open_vault_key(
                &wrap.seal_vault_key(&reused.key).unwrap(),
                reused.key.scope(),
            )
            .unwrap(),
    );
    assert!(
        exposed_wrap
            .open_vault_key(
                &fresh_wrap.seal_vault_key(&next.key).unwrap(),
                next.key.scope()
            )
            .is_err()
    );
    assert!(
        exposed_wrap
            .open_vault_key(
                &fresh_wrap.seal_vault_key(&other.key).unwrap(),
                other.key.scope()
            )
            .is_err()
    );
}

#[test]
fn h5_same_file_new_object_version_uses_independent_dek() {
    let f = Fixture::new(scope(ContainerKind::Space, 20, 1), ContentSuite::Aes256Gcm);
    let old = &f.objects[0];
    let mut current = old.entry.file;
    current.object_version += 1;
    let (mut writer, new_key) = FileEncryptor::create(
        current,
        ContentSuite::Aes256Gcm,
        ChunkSize::KiB64,
        PLAIN.len() as u64,
        Vec::new(),
    )
    .unwrap();
    writer.write(PLAIN).unwrap();
    let (_, new_bytes) = writer.finish().unwrap();
    let captured = FileKey::fixed(*old.dek.expose());
    assert!(reads(&old.bytes, &captured, &old.entry.file));
    assert!(reads(&new_bytes, &new_key, &current));
    assert!(!reads(&new_bytes, &captured, &current));
    assert!(!reads(&old.bytes, &new_key, &old.entry.file));
}
