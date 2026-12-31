//! Explicitly opt-in synthetic-image evidence. The two independent key
//! holders use existing candidate grant/wrapping primitives; no real trust
//! or production key provisioning is implemented.
use crate::VaultError;
use duovault_vault_crypto::{
    ContainerId, ContainerKind, DeviceId, FileId, Scope,
    file::{ChunkSize, ContentKind, ContentSuite, EncryptedFile, FileContext, FileEncryptor},
    grant::{DeviceIdentity, DevicePublicKeys, GrantMemberStatus, MemberGrantSnapshot},
    keys::{ContainerKey, FileKey},
};
use std::sync::Arc;
use zeroize::Zeroizing;

const MARKER: &[u8] = b"DUETVAULT-SYNTHETIC-IMAGE-NOT-USER-DATA";
const IMAGE_LEN: usize = 54 + 16 * 16 * 3;
fn synthetic_bmp() -> Zeroizing<Vec<u8>> {
    let mut image = Zeroizing::new(vec![0; IMAGE_LEN]);
    image[..2].copy_from_slice(b"BM");
    image[2..6].copy_from_slice(&u32::try_from(IMAGE_LEN).unwrap_or_default().to_le_bytes());
    image[10..14].copy_from_slice(&54_u32.to_le_bytes());
    image[14..18].copy_from_slice(&40_u32.to_le_bytes());
    image[18..22].copy_from_slice(&16_u32.to_le_bytes());
    image[22..26].copy_from_slice(&16_u32.to_le_bytes());
    image[26..28].copy_from_slice(&1_u16.to_le_bytes());
    image[28..30].copy_from_slice(&24_u16.to_le_bytes());
    image[34..38].copy_from_slice(&(16_u32 * 16 * 3).to_le_bytes());
    for (i, b) in image[54..].iter_mut().enumerate() {
        *b = i.to_le_bytes()[0].wrapping_mul(13);
    }
    image[54..54 + MARKER.len()].copy_from_slice(MARKER);
    image
}

/// The private key remains inside the test object; only ciphertext and its digest
/// cross FFI. This is intentionally absent from ordinary Debug/Release builds.
#[derive(uniffi::Object)]
pub struct DevPeerFixtureImage {
    bytes: Vec<u8>,
    digest: [u8; 32],
    context: FileContext,
    key: FileKey,
}

#[uniffi::export]
impl DevPeerFixtureImage {
    /// Encrypt the fixed fake BMP in the given Space/epoch/object context.
    /// # Errors
    /// Invalid identifiers, epoch or encryption failure.
    #[uniffi::constructor]
    pub fn new(space: Vec<u8>, epoch: u64, object: Vec<u8>) -> Result<Arc<Self>, VaultError> {
        let context = fixture_context(space, epoch, object)?;
        let image = synthetic_bmp();
        let (mut writer, key) = FileEncryptor::create(
            context,
            ContentSuite::Aes256Gcm,
            ChunkSize::KiB64,
            image.len() as u64,
            Vec::new(),
        )?;
        writer.write(&image)?;
        let (digest, bytes) = writer.finish()?;
        Ok(Arc::new(Self {
            bytes,
            digest: digest.encrypted_sha256,
            context,
            key,
        }))
    }

    #[must_use]
    pub fn ciphertext(&self) -> Vec<u8> {
        self.bytes.clone()
    }
    #[must_use]
    pub fn ciphertext_digest(&self) -> Vec<u8> {
        self.digest.to_vec()
    }

    /// Check the exact fake bitmap against authenticated core decryption. No
    /// plaintext leaves Rust, not even through this evidence method.
    #[must_use]
    #[allow(clippy::needless_pass_by_value)] // UniFFI transfers an owned byte array.
    pub fn authentic_synthetic_image(&self, ciphertext: Vec<u8>) -> bool {
        check_image(&ciphertext, &self.key, &self.context)
    }
}

fn fixture_context(space: Vec<u8>, epoch: u64, object: Vec<u8>) -> Result<FileContext, VaultError> {
    let scope = Scope::new(
        ContainerKind::Space,
        ContainerId::new(space.try_into().map_err(|_| VaultError::InvalidInput)?)?,
        epoch,
    )?;
    Ok(FileContext {
        scope,
        file: FileId::new(object.try_into().map_err(|_| VaultError::InvalidInput)?)?,
        object_version: 1,
        kind: ContentKind::Original,
    })
}
fn device_id(raw: Vec<u8>) -> Result<DeviceId, VaultError> {
    Ok(DeviceId::new(
        raw.try_into().map_err(|_| VaultError::InvalidInput)?,
    )?)
}
fn check_image(ciphertext: &[u8], key: &FileKey, context: &FileContext) -> bool {
    let Ok(mut file) = EncryptedFile::open(ciphertext, key, context) else {
        return false;
    };
    if file.verify_all().is_err() {
        return false;
    }
    let mut buffer = Zeroizing::new(vec![0; IMAGE_LEN + 1]);
    file.read_at(0, &mut buffer)
        .is_ok_and(|n| n == IMAGE_LEN && buffer[..n] == synthetic_bmp()[..])
}

/// Only encrypted grant and wrapped file key; no device or container secret.
#[derive(uniffi::Record)]
pub struct DevPeerFixtureGrant {
    pub sealed_grant: Vec<u8>,
    pub wrapped_file_key: Vec<u8>,
}

/// Independent candidate owner key holder. Explicit host feature only.
#[derive(uniffi::Object)]
pub struct DevPeerFixtureOwner {
    identity: DeviceIdentity,
    image: Arc<DevPeerFixtureImage>,
    container: ContainerKey,
    membership_version: u64,
}
#[uniffi::export]
impl DevPeerFixtureOwner {
    /// # Errors
    /// Invalid fixture context or failed cryptographic generation.
    #[uniffi::constructor]
    pub fn new(
        device: Vec<u8>,
        space: Vec<u8>,
        epoch: u64,
        object: Vec<u8>,
        membership_version: u64,
    ) -> Result<Arc<Self>, VaultError> {
        if membership_version == 0 {
            return Err(VaultError::InvalidInput);
        }
        let identity = DeviceIdentity::generate(device_id(device)?)?;
        let image = DevPeerFixtureImage::new(space, epoch, object)?;
        let container = ContainerKey::generate(image.context.scope)?;
        Ok(Arc::new(Self {
            identity,
            image,
            container,
            membership_version,
        }))
    }
    #[must_use]
    pub fn image(&self) -> Arc<DevPeerFixtureImage> {
        self.image.clone()
    }
    #[must_use]
    pub fn public_identity(&self) -> Vec<u8> {
        self.identity.public().to_bytes()
    }
    /// The caller/test harness must pre-bind the expected public identity.
    /// # Errors
    /// Wrong device, malformed identity, or candidate encryption failure.
    #[allow(clippy::needless_pass_by_value)] // UniFFI owned bytes
    pub fn grant_for_peer(
        &self,
        recipient_public: Vec<u8>,
        expected_device: Vec<u8>,
    ) -> Result<DevPeerFixtureGrant, VaultError> {
        let recipient = DevicePublicKeys::from_bytes(&recipient_public)?;
        if recipient.device() != device_id(expected_device)?
            || recipient.device() == self.identity.public().device()
        {
            return Err(VaultError::InvalidInput);
        }
        // This dev-only host fixture receives an independently pre-bound
        // synthetic peer from its harness; not a production roster authority.
        let snapshot = MemberGrantSnapshot::from_owner_view(
            self.container.scope(),
            self.membership_version,
            self.identity.public(),
            &recipient,
            GrantMemberStatus::Active,
        );
        Ok(DevPeerFixtureGrant {
            sealed_grant: self.identity.grant(
                &self.container,
                &recipient,
                self.membership_version,
                &snapshot,
            )?,
            wrapped_file_key: self
                .container
                .wrap_file_key(&self.image.key, &self.image.context)?,
        })
    }
}

/// Independent recipient, with only its own keypair and expected binding. The
/// fixture never exposes a container/file key, not even after decryption.
#[derive(uniffi::Object)]
pub struct DevPeerFixtureRecipient {
    identity: DeviceIdentity,
    context: FileContext,
    owner: DevicePublicKeys,
    membership_version: u64,
}
#[uniffi::export]
impl DevPeerFixtureRecipient {
    /// # Errors
    /// Invalid fixture identity/context/version or key generation failure.
    #[uniffi::constructor]
    #[allow(clippy::needless_pass_by_value)] // UniFFI owned public identity bytes
    pub fn new(
        device: Vec<u8>,
        owner_device: Vec<u8>,
        owner_public: Vec<u8>,
        space: Vec<u8>,
        epoch: u64,
        object: Vec<u8>,
        membership_version: u64,
    ) -> Result<Arc<Self>, VaultError> {
        let device = device_id(device)?;
        let owner_id = device_id(owner_device)?;
        let owner = DevicePublicKeys::from_bytes(&owner_public)?;
        if device == owner_id || owner.device() != owner_id || membership_version == 0 {
            return Err(VaultError::InvalidInput);
        }
        Ok(Arc::new(Self {
            identity: DeviceIdentity::generate(device)?,
            context: fixture_context(space, epoch, object)?,
            owner,
            membership_version,
        }))
    }
    #[must_use]
    pub fn public_identity(&self) -> Vec<u8> {
        self.identity.public().to_bytes()
    }
    /// Local candidate grant acceptance, bound to the exact expected scope and
    /// current positive membership version before unwrapping any file key.
    /// This does not replace server authorization or independent G2 review.
    #[must_use]
    #[allow(clippy::needless_pass_by_value)] // UniFFI owned bytes/record
    pub fn authenticate_download(&self, grant: DevPeerFixtureGrant, ciphertext: Vec<u8>) -> bool {
        let Ok(accepted) = self.identity.accept_grant(
            &grant.sealed_grant,
            self.context.scope,
            self.membership_version,
            &self.owner,
        ) else {
            return false;
        };
        // The core checks the expected scope and minimum membership version.
        // This fixture also requires the exact current membership version
        // before unwrapping any key.
        if accepted.key.scope() != self.context.scope
            || accepted.membership_version != self.membership_version
        {
            return false;
        }
        let Ok(key) = accepted
            .key
            .unwrap_file_key(&grant.wrapped_file_key, &self.context)
        else {
            return false;
        };
        check_image(&ciphertext, &key, &self.context)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn independent_recipient_accepts_only_bound_candidate_grant() {
        let owner = DevPeerFixtureOwner::new(vec![11; 16], vec![1; 16], 1, vec![2; 16], 2).unwrap();
        let recipient = DevPeerFixtureRecipient::new(
            vec![12; 16],
            vec![11; 16],
            owner.public_identity(),
            vec![1; 16],
            1,
            vec![2; 16],
            2,
        )
        .unwrap();
        let stranger = DevPeerFixtureRecipient::new(
            vec![13; 16],
            vec![11; 16],
            owner.public_identity(),
            vec![1; 16],
            1,
            vec![2; 16],
            2,
        )
        .unwrap();
        let impersonator =
            DevPeerFixtureOwner::new(vec![11; 16], vec![1; 16], 1, vec![2; 16], 2).unwrap();
        let grant = || {
            owner
                .grant_for_peer(recipient.public_identity(), vec![12; 16])
                .unwrap()
        };
        assert!(recipient.authenticate_download(grant(), owner.image().ciphertext()));
        assert!(!stranger.authenticate_download(grant(), owner.image().ciphertext()));
        assert!(
            !recipient.authenticate_download(
                impersonator
                    .grant_for_peer(recipient.public_identity(), vec![12; 16])
                    .unwrap(),
                impersonator.image().ciphertext()
            )
        );
        assert_eq!(
            owner
                .identity
                .grant(
                    &owner.container,
                    recipient.identity.public(),
                    0,
                    &MemberGrantSnapshot::from_owner_view(
                        owner.container.scope(),
                        0,
                        owner.identity.public(),
                        recipient.identity.public(),
                        GrantMemberStatus::Active
                    )
                )
                .err(),
            Some(duovault_vault_crypto::Error::ContextMismatch)
        );
        for version in [1, 3] {
            let mut bad = grant();
            bad.sealed_grant = owner
                .identity
                .grant(
                    &owner.container,
                    recipient.identity.public(),
                    version,
                    &MemberGrantSnapshot::from_owner_view(
                        owner.container.scope(),
                        version,
                        owner.identity.public(),
                        recipient.identity.public(),
                        GrantMemberStatus::Active,
                    ),
                )
                .unwrap();
            assert!(!recipient.authenticate_download(bad, owner.image().ciphertext()));
        }
        let wrong_scope =
            Scope::new(ContainerKind::Space, owner.image.context.scope.id(), 2).unwrap();
        let wrong_epoch = ContainerKey::generate(wrong_scope).unwrap();
        let mut bad = grant();
        bad.sealed_grant = owner
            .identity
            .grant(
                &wrong_epoch,
                recipient.identity.public(),
                2,
                &MemberGrantSnapshot::from_owner_view(
                    wrong_epoch.scope(),
                    2,
                    owner.identity.public(),
                    recipient.identity.public(),
                    GrantMemberStatus::Active,
                ),
            )
            .unwrap();
        assert!(!recipient.authenticate_download(bad, owner.image().ciphertext()));
        assert!(
            owner
                .grant_for_peer(stranger.public_identity(), vec![12; 16])
                .is_err()
        );
        let mut bad = grant();
        *bad.wrapped_file_key.last_mut().unwrap() ^= 1;
        assert!(!recipient.authenticate_download(bad, owner.image().ciphertext()));
        let mut bad = grant();
        *bad.sealed_grant.last_mut().unwrap() ^= 1;
        assert!(!recipient.authenticate_download(bad, owner.image().ciphertext()));
    }
    #[test]
    fn synthetic_image_ciphertext_and_context_are_authenticated() {
        let a = DevPeerFixtureImage::new(vec![1; 16], 1, vec![2; 16]).unwrap();
        let b = DevPeerFixtureImage::new(vec![1; 16], 1, vec![3; 16]).unwrap();
        let c = DevPeerFixtureImage::new(vec![1; 16], 1, vec![2; 16]).unwrap();
        let bytes = a.ciphertext();
        assert_eq!(a.ciphertext_digest().len(), 32);
        assert!(!bytes.windows(MARKER.len()).any(|x| x == MARKER));
        assert!(a.authentic_synthetic_image(bytes.clone()));
        assert!(!b.authentic_synthetic_image(bytes.clone()));
        assert_ne!(bytes, c.ciphertext());
        let mut tampered = bytes;
        *tampered.last_mut().unwrap() ^= 1;
        assert!(!a.authentic_synthetic_image(tampered));
        assert!(DevPeerFixtureImage::new(vec![1; 15], 1, vec![2; 16]).is_err());
        assert!(DevPeerFixtureImage::new(vec![1; 16], 0, vec![2; 16]).is_err());
    }
}
