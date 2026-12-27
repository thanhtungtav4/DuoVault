//! Trình đọc gặp dữ liệu bất kỳ: không panic, không chấp nhận.
//!
//! Đây là lớp kiểm chạy trong mọi CI; fuzz dài có dẫn hướng độ phủ là việc
//! riêng của cổng G2.
#![allow(clippy::unwrap_used)]
mod common;

use std::sync::OnceLock;

use common::{device, encrypt, file_in, space, vault};
use duovault_vault_crypto::file::{ContentSuite, EncryptedFile};
use duovault_vault_crypto::grant::{DeviceIdentity, DevicePublicKeys};
use duovault_vault_crypto::keys::{ContainerKey, FileKey};
use duovault_vault_crypto::manifest::{Anchor, Change, Entry, Manifest};
use duovault_vault_crypto::slots::{DeviceWrapKey, RecoveryKey, open_with_password};
use proptest::collection::vec;
use proptest::prelude::*;
use proptest::sample::Index;

struct Samples {
    file: Vec<u8>,
    file_key: FileKey,
    container: ContainerKey,
    wrapped: Vec<u8>,
    identity: DeviceIdentity,
    grant: Vec<u8>,
    manifest: Vec<u8>,
    anchor: Vec<u8>,
}

fn samples() -> &'static Samples {
    static SAMPLES: OnceLock<Samples> = OnceLock::new();
    SAMPLES.get_or_init(|| {
        let context = file_in(space(1), 1);
        let (file, file_key, digest) = encrypt(context, ContentSuite::Aes256Gcm, &[7; 300]);
        let container = ContainerKey::generate(space(1)).unwrap();
        let wrapped = container.wrap_file_key(&file_key, &context).unwrap();
        let identity = DeviceIdentity::generate(device(1)).unwrap();
        let grant = identity.grant(&container, identity.public(), 1).unwrap();
        let (metadata_key, _) = container.create_metadata_key().unwrap();
        let entry = Entry {
            file: context,
            digest,
            wrapped_key: wrapped.clone(),
            sealed_metadata: metadata_key.seal(&context, b"fake.jpg").unwrap(),
        };
        let change = Change {
            scope: space(1),
            policy_version: 1,
            membership_version: 1,
            created_at: 1,
        };
        let manifest = Manifest::sign(&identity, None, change, vec![entry]).unwrap();
        let (_, anchor, _) =
            Manifest::open(&manifest, &space(1), None, &[], |_| Some(identity.public())).unwrap();
        Samples {
            file,
            file_key,
            container,
            wrapped,
            identity,
            grant,
            manifest,
            anchor: anchor.to_bytes(),
        }
    })
}

/// Sửa một mẫu hợp lệ: ghi đè, chèn, xóa, cắt. Luôn khác bản gốc.
fn mutate(bytes: &[u8], edits: &[(u8, Index, Vec<u8>)]) -> Option<Vec<u8>> {
    let mut out = bytes.to_vec();
    for (kind, at, data) in edits {
        if out.is_empty() {
            break;
        }
        let at = at.index(out.len());
        match kind % 4 {
            0 => out[at..].iter_mut().zip(data).for_each(|(o, d)| *o = *d),
            1 => drop(out.splice(at..at, data.iter().copied())),
            2 => drop(out.drain(at..(at + data.len()).min(out.len()))),
            _ => out.truncate(at),
        }
    }
    (out != bytes).then_some(out)
}

fn assert_rejected(bytes: &[u8]) {
    let s = samples();
    let context = file_in(space(1), 1);
    assert!(EncryptedFile::open(bytes, &s.file_key, &context).is_err());
    assert!(s.container.unwrap_file_key(bytes, &context).is_err());
    assert!(s.container.unwrap_metadata_key(bytes).is_err());
    assert!(
        s.identity
            .accept_grant(bytes, space(1).id(), s.identity.public())
            .is_err()
    );
    assert!(Manifest::open(bytes, &space(1), None, &[], |_| Some(s.identity.public())).is_err());
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 2_000, failure_persistence: None, ..ProptestConfig::default() })]

    #[test]
    fn arbitrary_bytes_are_rejected(bytes in vec(any::<u8>(), 0..600)) {
        assert_rejected(&bytes);
        prop_assert!(DevicePublicKeys::from_bytes(&bytes).is_err());
        prop_assert!(Anchor::from_bytes(&bytes).is_err());
        prop_assert!(open_with_password(&bytes, "fake", vault(), 1).is_err());
        let wrap = DeviceWrapKey::from_hardware(device(1), &[1; 32]).unwrap();
        prop_assert!(DeviceIdentity::open(&bytes, &wrap).is_err());
    }

    #[test]
    fn mutated_samples_are_rejected(
        which in 0..4usize,
        edits in vec((any::<u8>(), any::<Index>(), vec(any::<u8>(), 0..40)), 1..4),
    ) {
        let s = samples();
        let sample = [&s.file, &s.wrapped, &s.grant, &s.manifest][which];
        if let Some(bytes) = mutate(sample, &edits) {
            assert_rejected(&bytes);
        }
    }

    /// Mốc không có chữ ký (máy tự giữ), nên chỉ đòi một cách biểu diễn duy nhất.
    #[test]
    fn anchors_have_one_encoding(
        edits in vec((any::<u8>(), any::<Index>(), vec(any::<u8>(), 0..40)), 1..4),
    ) {
        if let Some(bytes) = mutate(&samples().anchor, &edits)
            && let Ok(anchor) = Anchor::from_bytes(&bytes)
        {
            prop_assert_eq!(anchor.to_bytes(), bytes);
        }
    }

    #[test]
    fn arbitrary_recovery_text_never_panics(text in any::<String>()) {
        prop_assert!(RecoveryKey::from_display(&text).is_err());
    }
}
