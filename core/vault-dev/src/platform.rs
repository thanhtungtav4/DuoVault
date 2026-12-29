//! Những thứ chỉ hệ điều hành làm được: Keychain và số chỗ trống.

use std::sync::{Arc, Mutex};

use duovault_vault_crypto::DeviceId;
use duovault_vault_crypto::grant::DeviceIdentity;
use duovault_vault_crypto::slots::DeviceWrapKey;
use duovault_vault_store::disk::StdDisk;
use duovault_vault_store::{AnchorStore, Error as StoreError};
use zeroize::Zeroizing;

use crate::VaultError;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, uniffi::Enum)]
pub enum SecretItem {
    /// ID thiết bị và khóa bọc. Bí mật.
    DeviceKey,
    /// Khóa ký của thiết bị, đã bọc bằng `DeviceKey`.
    Identity,
    /// Mốc chống quay lui.
    Anchor,
}

/// Kho không đọc hay ghi được lúc này, ví dụ máy đang khóa.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Error)]
pub enum PlatformError {
    Unavailable,
}

impl std::fmt::Display for PlatformError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("vault_dev.platform_unavailable")
    }
}

impl std::error::Error for PlatformError {}

/// Lỗi lạ từ phía app. Bỏ nội dung của nó: đó là chữ do nơi khác viết.
impl From<uniffi::UnexpectedUniFFICallbackError> for PlatformError {
    fn from(_: uniffi::UnexpectedUniFFICallbackError) -> Self {
        Self::Unavailable
    }
}

/// App hiện thực bằng Keychain, chỉ trên máy này, không đồng bộ iCloud.
#[uniffi::export(with_foreign)]
pub trait Platform: Send + Sync {
    /// `None` chỉ khi chắc chắn chưa có.
    ///
    /// # Errors
    /// Khi chưa đọc được. Khác với chưa có.
    fn load(&self, item: SecretItem) -> Result<Option<Vec<u8>>, PlatformError>;

    /// Ghi đè nếu đã có.
    ///
    /// # Errors
    /// Khi chưa ghi được.
    fn save(&self, item: SecretItem, value: Vec<u8>) -> Result<(), PlatformError>;

    /// `None` khi hệ điều hành không trả lời.
    fn free_bytes(&self) -> Option<u64>;
}

// Dev-only process-wide serialization. Each adapter retains the actual open
// StdDisk (and thus its directory flock) so the same folder cannot be opened
// by an independent process during a transaction. Across different folders
// or native processes this is NOT a secure-store CAS; production adapters
// need a separately approved native atomic durable record contract.
static ANCHOR_CAS: Mutex<()> = Mutex::new(());

pub(crate) struct Anchors {
    platform: Arc<dyn Platform>,
    _directory: StdDisk,
}

impl Anchors {
    pub(crate) fn new(platform: Arc<dyn Platform>, disk: &StdDisk) -> Self {
        Self {
            platform,
            _directory: disk.clone(),
        }
    }
}

impl AnchorStore for Anchors {
    fn load(&self) -> Result<Option<Vec<u8>>, StoreError> {
        let _guard = ANCHOR_CAS.lock().map_err(|_| StoreError::Io)?;
        self.platform
            .load(SecretItem::Anchor)
            .map_err(|_| StoreError::Io)
    }

    fn compare_and_swap(
        &self,
        expected: Option<&[u8]>,
        replacement: &[u8],
    ) -> Result<bool, StoreError> {
        let _guard = ANCHOR_CAS.lock().map_err(|_| StoreError::Io)?;
        let current = self
            .platform
            .load(SecretItem::Anchor)
            .map_err(|_| StoreError::Io)?;
        if current.as_deref() != expected {
            return Ok(false);
        }
        // A platform error is ambiguous; caller re-reads the authoritative
        // store under the same mutex before making a decision.
        self.platform
            .save(SecretItem::Anchor, replacement.to_vec())
            .map_err(|_| StoreError::Io)?;
        Ok(true)
    }
}

/// Tạo khóa thiết bị và đọc lại từ Keychain trước khi dùng: két ký bằng một khóa
/// chưa lưu được thì lần sau không mở được nữa.
///
/// Ghi đè khóa cũ, nên chỉ gọi khi đã chắc chắn máy chưa có két.
pub(crate) fn create_identity(platform: &dyn Platform) -> Result<DeviceIdentity, VaultError> {
    let device = DeviceId::new(crate::vault::random_id()?)?;
    let key = DeviceWrapKey::generate(device)?;
    let mut record = Zeroizing::new(Vec::with_capacity(48));
    record.extend_from_slice(device.as_bytes());
    record.extend_from_slice(key.expose_for_hardware());
    save(platform, SecretItem::DeviceKey, record.to_vec())?;
    let sealed = DeviceIdentity::generate(device)?.seal(&key)?;
    save(platform, SecretItem::Identity, sealed)?;
    load_identity(platform)
}

pub(crate) fn load_identity(platform: &dyn Platform) -> Result<DeviceIdentity, VaultError> {
    let record = Zeroizing::new(load(platform, SecretItem::DeviceKey)?);
    let sealed = load(platform, SecretItem::Identity)?;
    let (device, key) = record
        .split_first_chunk::<16>()
        .ok_or(VaultError::DeviceKeysMissing)?;
    let key = DeviceWrapKey::from_hardware(DeviceId::new(*device)?, key)?;
    Ok(DeviceIdentity::open(&sealed, &key)?)
}

fn load(platform: &dyn Platform, item: SecretItem) -> Result<Vec<u8>, VaultError> {
    platform
        .load(item)
        .map_err(|_| VaultError::Unavailable)?
        .ok_or(VaultError::DeviceKeysMissing)
}

fn save(platform: &dyn Platform, item: SecretItem, value: Vec<u8>) -> Result<(), VaultError> {
    platform
        .save(item, value)
        .map_err(|_| VaultError::Unavailable)
}

#[cfg(test)]
use crate::parser_cases;

#[cfg(test)]
mod tests {
    use super::*;

    /// In-memory only; never reads any OS key store.
    struct Fake {
        device_key: Vec<u8>,
        identity: Vec<u8>,
    }
    impl Platform for Fake {
        fn load(&self, item: SecretItem) -> Result<Option<Vec<u8>>, PlatformError> {
            Ok(match item {
                SecretItem::DeviceKey => Some(self.device_key.clone()),
                SecretItem::Identity => Some(self.identity.clone()),
                SecretItem::Anchor => None,
            })
        }
        fn save(&self, _: SecretItem, _: Vec<u8>) -> Result<(), PlatformError> {
            Err(PlatformError::Unavailable)
        }
        fn free_bytes(&self) -> Option<u64> {
            None
        }
    }

    #[test]
    fn dev_anchor_compare_and_swap_has_one_winner() {
        use std::sync::Barrier;
        struct AnchorFake(Mutex<Option<Vec<u8>>>);
        impl Platform for AnchorFake {
            fn load(&self, item: SecretItem) -> Result<Option<Vec<u8>>, PlatformError> {
                assert_eq!(item, SecretItem::Anchor);
                Ok(self.0.lock().unwrap().clone())
            }
            fn save(&self, item: SecretItem, value: Vec<u8>) -> Result<(), PlatformError> {
                assert_eq!(item, SecretItem::Anchor);
                *self.0.lock().unwrap() = Some(value);
                Ok(())
            }
            fn free_bytes(&self) -> Option<u64> {
                None
            }
        }
        let root =
            std::env::temp_dir().join(format!("duetvault-anchor-cas-{}", std::process::id()));
        let disk = StdDisk::open(&root, || None).unwrap();
        let platform = Arc::new(AnchorFake(Mutex::new(None)));
        let a = Anchors::new(platform.clone(), &disk);
        let b = Anchors::new(platform, &disk);
        let barrier = Barrier::new(2);
        let (one, two) = std::thread::scope(|scope| {
            let one = scope.spawn(|| {
                barrier.wait();
                a.compare_and_swap(None, b"one").unwrap()
            });
            let two = scope.spawn(|| {
                barrier.wait();
                b.compare_and_swap(None, b"two").unwrap()
            });
            (one.join().unwrap(), two.join().unwrap())
        });
        assert_ne!(one, two);
        let expected = if one { b"one" } else { b"two" };
        assert_eq!(a.load().unwrap().as_deref(), Some(expected.as_slice()));
        drop((a, b, disk));
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn seeded_device_key_record_rejects_mutations() {
        let device = DeviceId::new([9; 16]).unwrap();
        let wrap = DeviceWrapKey::from_hardware(device, &[7; 32]).unwrap();
        let identity = DeviceIdentity::generate(device).unwrap();
        let record = [&device.as_bytes()[..], &[7; 32]].concat();
        let sealed = identity.seal(&wrap).unwrap();
        assert_eq!(
            load_identity(&Fake {
                device_key: record.clone(),
                identity: sealed.clone()
            })
            .unwrap()
            .public(),
            identity.public()
        );
        parser_cases::exercise(&record, |candidate| {
            assert!(
                load_identity(&Fake {
                    device_key: candidate.to_vec(),
                    identity: sealed.clone(),
                })
                .is_err()
            );
        });
    }
}
