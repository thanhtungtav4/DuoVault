//! Explicitly opt-in, synthetic-image evidence. This does not issue grants,
//! confer device trust, or make the generated key available to a second user.
use crate::VaultError;
use duovault_vault_crypto::{
    ContainerId, ContainerKind, FileId, Scope,
    file::{ChunkSize, ContentKind, ContentSuite, EncryptedFile, FileContext, FileEncryptor},
    keys::FileKey,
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
        let scope = Scope::new(
            ContainerKind::Space,
            ContainerId::new(space.try_into().map_err(|_| VaultError::InvalidInput)?)?,
            epoch,
        )?;
        let context = FileContext {
            scope,
            file: FileId::new(object.try_into().map_err(|_| VaultError::InvalidInput)?)?,
            object_version: 1,
            kind: ContentKind::Original,
        };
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
        let Ok(mut file) = EncryptedFile::open(ciphertext.as_slice(), &self.key, &self.context)
        else {
            return false;
        };
        if file.verify_all().is_err() {
            return false;
        }
        let mut buffer = Zeroizing::new(vec![0; IMAGE_LEN + 1]);
        file.read_at(0, &mut buffer)
            .is_ok_and(|n| n == IMAGE_LEN && buffer[..n] == synthetic_bmp()[..])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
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
