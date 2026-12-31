#![allow(dead_code, clippy::cast_possible_truncation, clippy::unwrap_used)]
use duovault_vault_crypto::file::{
    ChunkSize, ContentKind, ContentSuite, EncryptedDigest, FileContext, FileEncryptor,
};
use duovault_vault_crypto::keys::FileKey;
use duovault_vault_crypto::{ContainerId, ContainerKind, DeviceId, FileId, Scope};

pub const SUITES: [ContentSuite; 2] = [ContentSuite::Aes256Gcm, ContentSuite::XChaCha20Poly1305];

pub fn scope(kind: ContainerKind, id: u8, epoch: u64) -> Scope {
    Scope::new(kind, ContainerId::new([id; 16]).unwrap(), epoch).unwrap()
}

pub fn space(epoch: u64) -> Scope {
    scope(ContainerKind::Space, 7, epoch)
}

pub fn vault() -> Scope {
    scope(ContainerKind::Vault, 9, 1)
}

pub fn device(id: u8) -> DeviceId {
    DeviceId::new([id; 16]).unwrap()
}

pub fn file_in(scope: Scope, id: u8) -> FileContext {
    FileContext {
        scope,
        file: FileId::new([id; 16]).unwrap(),
        object_version: 1,
        kind: ContentKind::Original,
    }
}

/// Nội dung không lặp theo khúc, để đổi chỗ khúc luôn thấy được.
pub fn content(len: usize) -> Vec<u8> {
    (0..len)
        .map(|i| (i.wrapping_mul(31) ^ (i >> 8) ^ (i >> 16)) as u8)
        .collect()
}

pub fn encrypt(
    context: FileContext,
    suite: ContentSuite,
    plain: &[u8],
) -> (Vec<u8>, FileKey, EncryptedDigest) {
    let (mut writer, key) = FileEncryptor::create(
        context,
        suite,
        ChunkSize::KiB64,
        plain.len() as u64,
        Vec::new(),
    )
    .unwrap();
    for part in plain.chunks(10_007) {
        writer.write(part).unwrap();
    }
    let (digest, bytes) = writer.finish().unwrap();
    (bytes, key, digest)
}

// Existing synthetic fixtures explicitly assert a local owner view. This
// helper is test-only; production callers must verify roster provenance.
pub trait FixtureGrant {
    fn fixture_grant(
        &self,
        key: &duovault_vault_crypto::keys::ContainerKey,
        recipient: &duovault_vault_crypto::grant::DevicePublicKeys,
        version: u64,
    ) -> Result<Vec<u8>, duovault_vault_crypto::Error>;
}
impl FixtureGrant for duovault_vault_crypto::grant::DeviceIdentity {
    fn fixture_grant(
        &self,
        key: &duovault_vault_crypto::keys::ContainerKey,
        recipient: &duovault_vault_crypto::grant::DevicePublicKeys,
        version: u64,
    ) -> Result<Vec<u8>, duovault_vault_crypto::Error> {
        use duovault_vault_crypto::grant::{GrantMemberStatus, MemberGrantSnapshot};
        let snapshot = MemberGrantSnapshot::from_owner_view(
            key.scope(),
            version,
            self.public(),
            recipient,
            GrantMemberStatus::Active,
        );
        self.grant(key, recipient, version, &snapshot)
    }
}
