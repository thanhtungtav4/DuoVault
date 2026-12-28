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
use duovault_vault_crypto::pairing::{PairingOffer, SourcePairing};
use duovault_vault_crypto::slots::{
    DeviceWrapKey, PasswordCost, RecoveryKey, open_with_password, seal_with_password,
};
use duovault_vault_crypto::transfer::{IncomingTransfer, Terms};
use duovault_vault_crypto::vault::VaultSource;
use duovault_vault_crypto::{Scope, TransferId, backup};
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

/// Các chuỗi byte của một lần ghép cặp, chuyển và sao lưu.
struct Moves {
    phone: DeviceIdentity,
    qr: Vec<u8>,
    offer: Vec<u8>,
    first: Vec<u8>,
    reply: Vec<u8>,
    last: Vec<u8>,
    incoming: IncomingTransfer,
    package: Vec<u8>,
    terms: Terms,
    receipt: Vec<u8>,
    recovery: RecoveryKey,
    backup: Vec<u8>,
}

const TRANSFER: [u8; 16] = [5; 16];

fn empty_vault(owner: &DeviceIdentity) -> (ContainerKey, Vec<u8>, Vec<u8>) {
    let key = ContainerKey::generate(vault()).unwrap();
    let (_, metadata) = key.create_metadata_key().unwrap();
    let manifest = Manifest::sign(owner, None, change(vault()), Vec::new()).unwrap();
    (key, metadata, manifest)
}

fn new_offer(phone: &DeviceIdentity) -> PairingOffer {
    PairingOffer::create(phone, TransferId::new(TRANSFER).unwrap(), 0).unwrap()
}

fn moves() -> &'static Moves {
    static MOVES: OnceLock<Moves> = OnceLock::new();
    MOVES.get_or_init(|| {
        let owner = DeviceIdentity::generate(device(1)).unwrap();
        let phone = DeviceIdentity::generate(device(2)).unwrap();
        let (key, metadata, manifest) = empty_vault(&owner);
        let anchor = Manifest::open(&manifest, &vault(), None, &[], |_| Some(owner.public()))
            .unwrap()
            .1;
        let source = VaultSource {
            key: &key,
            wrapped_metadata_key: &metadata,
            manifest: &manifest,
            signer: owner.public(),
            anchor: &anchor,
        };
        let account = [owner.public().clone(), phone.public().clone()];
        let pairing = new_offer(&phone);
        let (qr, offer) = (pairing.qr().to_vec(), pairing.offer().to_vec());
        let (scanned, first) = SourcePairing::scan(&qr, &offer, 0).unwrap();
        let (destination, reply) = pairing.respond(&first, 0).unwrap();
        let sent = scanned
            .read_reply(&reply, 0)
            .unwrap()
            .send(&owner, &source, &account, 0)
            .unwrap();
        let incoming = destination
            .receive(&sent.message, &phone, 0)
            .unwrap()
            .confirm(&account, 0)
            .unwrap();
        let (_, receipt) = incoming
            .open_package(&sent.package)
            .unwrap()
            .finish(&phone)
            .unwrap();
        let recovery = RecoveryKey::generate().unwrap();
        let slots = backup::BackupSlots {
            password: &seal_with_password(&key, "fake", PasswordCost::MINIMUM, 1).unwrap(),
            password_version: 1,
            recovery: &recovery.seal_vault_key(&key, 1).unwrap(),
            recovery_version: 1,
        };
        let backup = backup::create(&source, &slots, 1, 0).unwrap();
        Moves {
            phone,
            qr,
            offer,
            first,
            reply,
            last: sent.message,
            incoming,
            package: sent.package,
            terms: sent.terms,
            receipt,
            recovery,
            backup,
        }
    })
}

fn assert_move_rejected(bytes: &[u8]) {
    let m = moves();
    assert!(SourcePairing::scan(&m.qr, bytes, 0).is_err());
    assert!(new_offer(&m.phone).respond(bytes, 0).is_err());
    let session = || {
        let offer = new_offer(&m.phone);
        let (source, first) = SourcePairing::scan(&offer.qr(), offer.offer(), 0).unwrap();
        (source, offer.respond(&first, 0).unwrap().0)
    };
    let (source, destination) = session();
    assert!(source.read_reply(bytes, 0).is_err());
    assert!(destination.receive(bytes, &m.phone, 0).is_err());
    assert!(m.incoming.open_package(bytes).is_err());
    assert!(m.terms.verify_receipt(bytes, m.phone.public()).is_err());
    let opened = backup::Backup::read(bytes, vault().id())
        .and_then(|backup| backup.open_with_recovery_key(&m.recovery, 0));
    assert!(opened.is_err());
}

fn change(scope: Scope) -> Change {
    Change {
        scope,
        policy_version: 1,
        membership_version: 1,
        created_at: 1,
    }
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
        let manifest = Manifest::sign(&identity, None, change(space(1)), vec![entry]).unwrap();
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

    #[test]
    fn arbitrary_bytes_never_pair_or_restore(bytes in vec(any::<u8>(), 0..1500)) {
        assert_move_rejected(&bytes);
        prop_assert!(SourcePairing::scan(&bytes, &moves().offer, 0).is_err());
        prop_assert!(Terms::from_bytes(&bytes).is_err());
    }

    #[test]
    fn mutated_moves_are_rejected(
        which in 0..7usize,
        edits in vec((any::<u8>(), any::<Index>(), vec(any::<u8>(), 0..40)), 1..4),
    ) {
        let m = moves();
        let sample = [
            &m.offer, &m.first, &m.reply, &m.last, &m.package, &m.receipt, &m.backup,
        ][which];
        if let Some(bytes) = mutate(sample, &edits) {
            assert_move_rejected(&bytes);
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
