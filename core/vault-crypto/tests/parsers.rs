//! Trình đọc gặp dữ liệu bất kỳ: không panic, không chấp nhận.
//!
//! Đây là lớp kiểm chạy trong mọi CI; fuzz dài có dẫn hướng độ phủ là việc
//! riêng của cổng G2.
#![allow(clippy::unwrap_used)]
mod common;
#[path = "../../test-vectors/parser_cases.rs"]
mod parser_cases;

use std::sync::OnceLock;

use common::{FixtureGrant, device, encrypt, file_in, space, vault};
use duovault_vault_crypto::file::{ContentSuite, EncryptedFile};
use duovault_vault_crypto::grant::{DeviceIdentity, DevicePublicKeys};
use duovault_vault_crypto::keys::{ContainerKey, FileKey, MetadataKey};
use duovault_vault_crypto::manifest::{Anchor, Change, Entry, Manifest, SignedHead};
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
use proptest::test_runner::RngSeed;

struct Samples {
    file: Vec<u8>,
    file_key: FileKey,
    container: ContainerKey,
    wrapped: Vec<u8>,
    identity: DeviceIdentity,
    grant: Vec<u8>,
    manifest: Vec<u8>,
    metadata_key: MetadataKey,
    wrapped_metadata: Vec<u8>,
    metadata: Vec<u8>,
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
        let mut scanned = scanned.read_reply(&reply, 0).unwrap();
        let shown = destination.code().as_str().to_owned();
        let proof = scanned.confirm_screen(&shown, owner.public(), 0).unwrap();
        let sent = scanned.send(&owner, &source, &account, proof, 0).unwrap();
        let mut incoming = destination.receive(&sent.message, &phone, 0).unwrap();
        let proof = incoming.confirm_screen(&shown, owner.public(), 0).unwrap();
        let incoming = incoming.confirm(&account, proof, 0).unwrap();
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
        let grant = identity
            .fixture_grant(&container, identity.public(), 1)
            .unwrap();
        let (metadata_key, wrapped_metadata) = container.create_metadata_key().unwrap();
        let metadata = metadata_key.seal(&context, b"fake.jpg").unwrap();
        let entry = Entry {
            file: context,
            digest,
            wrapped_key: wrapped.clone(),
            sealed_metadata: metadata.clone(),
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
            metadata_key,
            wrapped_metadata,
            metadata,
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
            .accept_grant(bytes, space(1), 1, s.identity.public())
            .is_err()
    );
    assert!(Manifest::open(bytes, &space(1), None, &[], |_| Some(s.identity.public())).is_err());
}

fn parser_config() -> ProptestConfig {
    // CI keeps its existing minimum and deterministic seed. Longer local runs
    // must supply explicit positive parameters; malformed values never fall back.
    let mut config = ProptestConfig::default();
    let cases = std::env::var("DUETVAULT_FUZZ_CASES")
        .ok()
        .map_or(2_000, |value| {
            value
                .parse::<u32>()
                .expect("DUETVAULT_FUZZ_CASES must be a decimal u32")
        });
    assert!(
        cases >= 2_000,
        "parser campaign must not reduce the CI case floor"
    );
    let seed = std::env::var("DUETVAULT_FUZZ_SEED")
        .ok()
        .map_or(0x7d26_a0b4_6532_91e5, |value| {
            value
                .parse::<u64>()
                .expect("DUETVAULT_FUZZ_SEED must be a decimal u64")
        });
    config.cases = cases;
    config.rng_seed = RngSeed::Fixed(seed);
    config.failure_persistence = None;
    config
}

proptest! {
    #![proptest_config(parser_config())]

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
        if let Ok(recovery) = RecoveryKey::from_display(&text) {
            let display = recovery.to_display();
            prop_assert_eq!(RecoveryKey::from_display(&display).unwrap().to_display(), display);
        }
    }
}

/// Each parser gets its own correctly typed, valid seed. Structural decoders
/// may legitimately accept another value; require canonical encoding instead
/// of incorrectly asserting that every mutation is invalid.
#[test]
fn seeded_structural_readers_roundtrip() {
    let s = samples();
    let m = moves();
    let public = s.identity.public().to_bytes();
    for (name, seed) in [
        ("DVPK", public),
        ("DVAN", s.anchor.clone()),
        ("DVTT", m.terms.to_bytes()),
    ] {
        parser_cases::exercise(&seed, |bytes| {
            let encoded = match name {
                "DVPK" => DevicePublicKeys::from_bytes(bytes).map(|v| v.to_bytes()),
                "DVAN" => Anchor::from_bytes(bytes).map(|v| v.to_bytes()),
                _ => Terms::from_bytes(bytes).map(|v| v.to_bytes()),
            };
            if let Ok(encoded) = encoded {
                assert_eq!(encoded, bytes, "{name}");
            }
        });
    }
    let display = m.recovery.to_display();
    parser_cases::exercise(display.as_bytes(), |bytes| {
        if let Ok(text) = std::str::from_utf8(bytes)
            && let Ok(key) = RecoveryKey::from_display(text)
        {
            // Crockford aliases and separators intentionally normalize.
            let canonical = key.to_display();
            assert_eq!(
                RecoveryKey::from_display(&canonical).unwrap().to_display(),
                canonical
            );
        }
    });
}

#[test]
fn seeded_authentication_readers_reject_mutations() {
    let s = samples();
    let m = moves();
    let context = file_in(space(1), 1);
    let wrap = DeviceWrapKey::from_hardware(device(1), &[1; 32]).unwrap();
    let vault_key = ContainerKey::generate(vault()).unwrap();
    let device_slot = wrap.seal_vault_key(&vault_key).unwrap();
    let identity = s.identity.seal(&wrap).unwrap();
    let recovery_slot = m.recovery.seal_vault_key(&vault_key, 1).unwrap();
    let state = m.incoming.seal(&wrap).unwrap();
    // Positive controls: these are accepted with the same authority and
    // context used for the mutated-input checks below.
    assert!(s.container.unwrap_metadata_key(&s.wrapped_metadata).is_ok());
    assert!(s.metadata_key.open(&context, &s.metadata).is_ok());
    assert!(wrap.open_vault_key(&device_slot, vault()).is_ok());
    assert!(DeviceIdentity::open(&identity, &wrap).is_ok());
    assert!(
        m.recovery
            .open_vault_key(&recovery_slot, vault(), 1)
            .is_ok()
    );
    assert!(IncomingTransfer::open(&state, &wrap, TransferId::new(TRANSFER).unwrap()).is_ok());
    parser_cases::exercise(&s.wrapped_metadata, |bytes| {
        assert!(s.container.unwrap_metadata_key(bytes).is_err());
    });
    parser_cases::exercise(&s.metadata, |bytes| {
        assert!(s.metadata_key.open(&context, bytes).is_err());
    });
    parser_cases::exercise(&device_slot, |bytes| {
        assert!(wrap.open_vault_key(bytes, vault()).is_err());
    });
    parser_cases::exercise(&identity, |bytes| {
        assert!(DeviceIdentity::open(bytes, &wrap).is_err());
    });
    parser_cases::exercise(&recovery_slot, |bytes| {
        assert!(m.recovery.open_vault_key(bytes, vault(), 1).is_err());
    });
    parser_cases::exercise(&state, |bytes| {
        assert!(IncomingTransfer::open(bytes, &wrap, TransferId::new(TRANSFER).unwrap()).is_err());
    });
    let head = Manifest::head_bytes(&s.manifest).unwrap();
    assert!(SignedHead::verify(head, |_| Some(s.identity.public())).is_ok());
    parser_cases::exercise(head, |bytes| {
        assert!(SignedHead::verify(bytes, |_| Some(s.identity.public())).is_err());
    });
}

// The earlier cross-format test checks rejection with unrelated Noise states.
// Here each corrupted handshake message is fed to precisely its original live
// state, so the negative result cannot be attributed to an unrelated session.
#[test]
fn seeded_pairing_messages_use_their_own_state() {
    let owner = DeviceIdentity::generate(device(1)).unwrap();
    let phone = DeviceIdentity::generate(device(2)).unwrap();
    let (key, metadata, manifest) = empty_vault(&owner);
    let anchor = Manifest::open(&manifest, &vault(), None, &[], |_| Some(owner.public()))
        .unwrap()
        .1;
    let vault = VaultSource {
        key: &key,
        wrapped_metadata_key: &metadata,
        manifest: &manifest,
        signer: owner.public(),
        anchor: &anchor,
    };
    let account = [owner.public().clone(), phone.public().clone()];
    for case in 0..64usize {
        // Fresh state for each case: respond/read_reply/receive are one-shot.
        let offer = new_offer(&phone);
        let (source, mut first) = SourcePairing::scan(&offer.qr(), offer.offer(), 0).unwrap();
        if case % 4 == 0 {
            let at = case * 71 % first.len();
            first[at] ^= 0x80;
            assert!(offer.respond(&first, 0).is_err());
            continue;
        }
        let (destination, mut reply) = offer.respond(&first, 0).unwrap();
        if case % 4 == 1 {
            let at = case * 71 % reply.len();
            reply[at] ^= 0x80;
            assert!(source.read_reply(&reply, 0).is_err());
            continue;
        }
        let mut source = source.read_reply(&reply, 0).unwrap();
        let shown = destination.code().as_str().to_owned();
        let proof = source.confirm_screen(&shown, owner.public(), 0).unwrap();
        let mut sent = source.send(&owner, &vault, &account, proof, 0).unwrap();
        if case % 4 == 2 {
            let at = case * 71 % sent.message.len();
            sent.message[at] ^= 0x80;
            assert!(destination.receive(&sent.message, &phone, 0).is_err());
            continue;
        }
        let mut incoming = destination.receive(&sent.message, &phone, 0).unwrap();
        let proof = incoming.confirm_screen(&shown, owner.public(), 0).unwrap();
        let incoming = incoming.confirm(&account, proof, 0).unwrap();
        assert!(incoming.open_package(&sent.package).is_ok());
    }
    let m = moves();
    parser_cases::exercise(&m.qr, |bytes| {
        // A changed secret is not authenticated by the visible offer hash.
        // Scanning alone may succeed; the holder must reject the first Noise
        // message when it cannot derive the same PSK.
        if let Ok((source, first)) = SourcePairing::scan(bytes, &m.offer, 0) {
            drop(source);
            // The one-shot holder for this exact offer cannot be cloned;
            // exercise the true live state with varied QR below instead.
            assert!(!first.is_empty());
        }
    });
    for at in 56..88 {
        let offer = new_offer(&phone);
        let mut qr = offer.qr().to_vec();
        qr[at] ^= 1;
        let (_, first) = SourcePairing::scan(&qr, offer.offer(), 0).unwrap();
        assert!(offer.respond(&first, 0).is_err());
    }
}
