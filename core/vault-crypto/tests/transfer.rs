//! Ghép cặp hai máy, chuyển két và sao lưu, gồm các kịch bản server độc hại và
//! người chụp lén mã QR.
#![allow(clippy::unwrap_used)]
mod common;

use common::{content, device, encrypt, file_in, scope, space, vault};
use duovault_vault_crypto::backup::{self, Backup, BackupSlots};
use duovault_vault_crypto::file::{ContentSuite, EncryptedFile};
use duovault_vault_crypto::grant::{DeviceIdentity, DevicePublicKeys};
use duovault_vault_crypto::keys::ContainerKey;
use duovault_vault_crypto::manifest::{Anchor, Change, Entry, Manifest};
use duovault_vault_crypto::pairing::{
    DestinationPairing, PAIRING_SECONDS, PairingOffer, SourcePairing, UnconfirmedTransfer,
    VerifiedDestination,
};
use duovault_vault_crypto::slots::{DeviceWrapKey, PasswordCost, RecoveryKey, seal_with_password};
use duovault_vault_crypto::transfer::{IncomingTransfer, OutgoingTransfer, Terms};
use duovault_vault_crypto::vault::VaultSource;
use duovault_vault_crypto::{ContainerId, ContainerKind, Error, FileId, Scope, TransferId};

const NOW: u64 = 1_800_000_000;

struct Fixture {
    owner: DeviceIdentity,
    key: ContainerKey,
    wrapped_metadata_key: Vec<u8>,
    manifest: Vec<u8>,
    anchor: Anchor,
    files: Vec<(FileId, Vec<u8>)>,
}

impl Fixture {
    fn new() -> Self {
        Self::in_scope(vault())
    }

    fn in_scope(scope: Scope) -> Self {
        Self::with_files(scope, &[(1, 70_000), (2, 10), (3, 10)])
    }

    fn with_files(scope: Scope, sizes: &[(u8, usize)]) -> Self {
        let owner = DeviceIdentity::generate(device(1)).unwrap();
        let key = ContainerKey::generate(scope).unwrap();
        let (metadata_key, wrapped_metadata_key) = key.create_metadata_key().unwrap();
        let mut files = Vec::new();
        let mut entries = Vec::new();
        for &(id, len) in sizes {
            let context = file_in(scope, id);
            let (bytes, file_key, digest) =
                encrypt(context, ContentSuite::Aes256Gcm, &content(len));
            entries.push(Entry {
                file: context,
                digest,
                wrapped_key: key.wrap_file_key(&file_key, &context).unwrap(),
                sealed_metadata: metadata_key.seal(&context, b"fake.jpg").unwrap(),
            });
            files.push((context.file, bytes));
        }
        let change = Change {
            scope,
            policy_version: 1,
            membership_version: 1,
            created_at: NOW,
        };
        let manifest = Manifest::sign(&owner, None, change, entries).unwrap();
        let anchor = anchor(&manifest, scope, &owner);
        Self {
            anchor,
            owner,
            key,
            wrapped_metadata_key,
            manifest,
            files,
        }
    }

    fn source(&self) -> VaultSource<'_> {
        VaultSource {
            key: &self.key,
            wrapped_metadata_key: &self.wrapped_metadata_key,
            manifest: &self.manifest,
            signer: self.owner.public(),
            anchor: &self.anchor,
        }
    }
}

fn anchor(manifest: &[u8], scope: Scope, signer: &DeviceIdentity) -> Anchor {
    Manifest::open(manifest, &scope, None, &[], |_| Some(signer.public()))
        .unwrap()
        .1
}

fn account(owner: &DeviceIdentity, phone: &DeviceIdentity) -> [DevicePublicKeys; 2] {
    [owner.public().clone(), phone.public().clone()]
}

fn new_phone() -> DeviceIdentity {
    DeviceIdentity::generate(device(2)).unwrap()
}

fn transfer_id(id: u8) -> TransferId {
    TransferId::new([id; 16]).unwrap()
}

fn offer(phone: &DeviceIdentity) -> PairingOffer {
    PairingOffer::create(phone, transfer_id(5), NOW).unwrap()
}

fn pair(phone: &DeviceIdentity) -> (VerifiedDestination, DestinationPairing) {
    let offer = offer(phone);
    let (source, first) = SourcePairing::scan(&offer.qr(), offer.offer(), NOW).unwrap();
    let (destination, reply) = offer.respond(&first, NOW).unwrap();
    (source.read_reply(&reply, NOW).unwrap(), destination)
}

// Existing test fixtures model an explicit user action; no production
// convenience API bypasses the new typed consent. Direct V4 tests below
// exercise all error cases and expiry after successful evidence issuance.
trait FixtureSend {
    fn fixture_send(
        self,
        identity: &DeviceIdentity,
        vault: &VaultSource<'_>,
        account: &[DevicePublicKeys],
        now: u64,
    ) -> Result<OutgoingTransfer, Error>;
}
impl FixtureSend for VerifiedDestination {
    fn fixture_send(
        mut self,
        identity: &DeviceIdentity,
        vault: &VaultSource<'_>,
        account: &[DevicePublicKeys],
        now: u64,
    ) -> Result<OutgoingTransfer, Error> {
        let shown = self.code().as_str().to_owned();
        let proof = self.confirm_screen(&shown, identity.public(), now)?;
        self.send(identity, vault, account, proof, now)
    }
}
trait FixtureConfirm {
    fn fixture_confirm(
        self,
        account: &[DevicePublicKeys],
        now: u64,
    ) -> Result<IncomingTransfer, Error>;
}
impl FixtureConfirm for UnconfirmedTransfer {
    fn fixture_confirm(
        mut self,
        account: &[DevicePublicKeys],
        now: u64,
    ) -> Result<IncomingTransfer, Error> {
        let shown = self.code().as_str().to_owned();
        let source = self.source().clone();
        let proof = self.confirm_screen(&shown, &source, now)?;
        self.confirm(account, proof, now)
    }
}

fn send(fixture: &Fixture, phone: &DeviceIdentity) -> (OutgoingTransfer, UnconfirmedTransfer) {
    let (source, destination) = pair(phone);
    let outgoing = source
        .fixture_send(
            &fixture.owner,
            &fixture.source(),
            &account(&fixture.owner, phone),
            NOW,
        )
        .unwrap();
    let incoming = destination.receive(&outgoing.message, phone, NOW).unwrap();
    (outgoing, incoming)
}

fn transferred(fixture: &Fixture, phone: &DeviceIdentity) -> (OutgoingTransfer, IncomingTransfer) {
    let (outgoing, incoming) = send(fixture, phone);
    let incoming = incoming
        .fixture_confirm(&account(&fixture.owner, phone), NOW)
        .unwrap();
    (outgoing, incoming)
}

fn flipped(bytes: &[u8], at: usize) -> Vec<u8> {
    let mut out = bytes.to_vec();
    out[at] ^= 1;
    out
}

#[test]
fn a_vault_moves_to_the_new_phone() {
    let (fixture, phone) = (Fixture::new(), new_phone());
    let (source, destination) = pair(&phone);
    assert_eq!(source.code(), destination.code());
    let code = source.code().as_str().to_owned();
    assert_eq!(code.len(), 9);
    assert!(code.bytes().all(|c| c.is_ascii_digit() || c == b' '));
    assert_eq!(source.destination(), phone.public());

    let outgoing = source
        .fixture_send(
            &fixture.owner,
            &fixture.source(),
            &account(&fixture.owner, &phone),
            NOW,
        )
        .unwrap();
    let unconfirmed = destination.receive(&outgoing.message, &phone, NOW).unwrap();
    assert_eq!(unconfirmed.code().as_str(), code);
    assert_eq!(unconfirmed.source(), fixture.owner.public());
    let incoming = unconfirmed
        .fixture_confirm(&account(&fixture.owner, &phone), NOW)
        .unwrap();
    assert_eq!(incoming.terms(), &outgoing.terms);
    assert_eq!(incoming.source(), fixture.owner.public());
    assert_eq!(incoming.terms().transfer(), transfer_id(5));
    assert_eq!(incoming.terms().objects(), 3);
    let total: usize = fixture.files.iter().map(|(_, bytes)| bytes.len()).sum();
    assert_eq!(incoming.terms().object_bytes(), total as u64);

    let mut received = incoming.open_package(&outgoing.package).unwrap();
    for (file, bytes) in &fixture.files {
        received.verify_object(file, &bytes.as_slice()).unwrap();
    }
    let (vault, receipt) = received.finish(&phone).unwrap();
    let vault = vault.into_vault();
    outgoing
        .terms
        .verify_receipt(&receipt, phone.public())
        .unwrap();

    let entry = vault.manifest.find(&fixture.files[0].0).unwrap();
    let file_key = vault
        .key
        .unwrap_file_key(&entry.wrapped_key, &entry.file)
        .unwrap();
    let mut file =
        EncryptedFile::open(fixture.files[0].1.as_slice(), &file_key, &entry.file).unwrap();
    let mut out = vec![0; 70_000];
    file.read_at(0, &mut out).unwrap();
    assert_eq!(out, content(70_000));
    assert_eq!(
        vault
            .metadata_key
            .open(&entry.file, &entry.sealed_metadata)
            .unwrap()
            .as_slice(),
        b"fake.jpg"
    );
}

#[test]
fn a_swapped_or_edited_offer_never_matches_the_qr() {
    let phone = new_phone();
    let honest = offer(&phone);
    let qr = honest.qr();
    // Server tráo lời mời của máy nó, cùng ID phiên.
    let server = offer(&new_phone());
    assert_eq!(
        SourcePairing::scan(&qr, server.offer(), NOW).err(),
        Some(Error::Authentication)
    );
    for at in 0..honest.offer().len() {
        let edited = flipped(honest.offer(), at);
        assert!(SourcePairing::scan(&qr, &edited, NOW).is_err(), "byte {at}");
    }
    // Phần đầu, ID phiên và mã băm sai bị chặn ngay lúc quét.
    for at in 0..56 {
        assert!(SourcePairing::scan(&flipped(&qr, at), honest.offer(), NOW).is_err());
    }
    assert!(SourcePairing::scan(&qr[..qr.len() - 1], honest.offer(), NOW).is_err());
    assert!(SourcePairing::scan(&[qr.as_slice(), &[0]].concat(), honest.offer(), NOW).is_err());
}

#[test]
fn a_server_without_the_qr_secret_cannot_pair() {
    let phone = new_phone();
    // Server biết trọn lời mời và mã băm, chỉ thiếu bí mật trong QR.
    for at in 56..88 {
        let offer = offer(&phone);
        let guess = flipped(&offer.qr(), at);
        let (_, first) = SourcePairing::scan(&guess, offer.offer(), NOW).unwrap();
        assert_eq!(
            offer.respond(&first, NOW).err(),
            Some(Error::Authentication)
        );
    }
}

#[test]
fn an_offer_expires_on_both_phones() {
    let phone = new_phone();
    let end = NOW + PAIRING_SECONDS;
    let old = offer(&phone);
    assert_eq!(
        SourcePairing::scan(&old.qr(), old.offer(), end).err(),
        Some(Error::Expired)
    );
    let (_, first) = SourcePairing::scan(&old.qr(), old.offer(), end - 1).unwrap();
    assert_eq!(old.respond(&first, end).err(), Some(Error::Expired));
    let fresh = offer(&phone);
    let (_, first) = SourcePairing::scan(&fresh.qr(), fresh.offer(), end - 1).unwrap();
    fresh.respond(&first, end - 1).unwrap();

    // Hạn áp cho mọi bước, không chỉ bước đầu.
    let fixture = Fixture::new();
    let account = account(&fixture.owner, &phone);
    let source = fixture.source();
    let offer = offer(&phone);
    let (scanned, first) = SourcePairing::scan(&offer.qr(), offer.offer(), NOW).unwrap();
    let (_, reply) = offer.respond(&first, NOW).unwrap();
    assert_eq!(scanned.read_reply(&reply, end).err(), Some(Error::Expired));
    let (mut verified, _) = pair(&phone);
    let shown = verified.code().as_str().to_owned();
    let proof = verified
        .confirm_screen(&shown, fixture.owner.public(), end - 1)
        .unwrap();
    let sent = verified.send(&fixture.owner, &source, &account, proof, end);
    assert_eq!(sent.err(), Some(Error::Expired));
    let (verified, destination) = pair(&phone);
    let sent = verified
        .fixture_send(&fixture.owner, &source, &account, end - 1)
        .unwrap();
    assert_eq!(
        destination.receive(&sent.message, &phone, end).err(),
        Some(Error::Expired)
    );
    let (sent, mut received) = send(&fixture, &phone);
    let shown = received.code().as_str().to_owned();
    let selected = received.source().clone();
    let proof = received.confirm_screen(&shown, &selected, end - 1).unwrap();
    assert_eq!(
        received.confirm(&account, proof, end).err(),
        Some(Error::Expired)
    );
    drop(sent);
}

/// Máy mới tự ghi hạn; máy cũ không được tin một hạn xa tùy ý.
#[test]
fn an_offer_cannot_grant_itself_a_long_life() {
    let phone = new_phone();
    let limit = NOW + PAIRING_SECONDS;
    let scan = |made_at| {
        let offer = PairingOffer::create(&phone, transfer_id(5), made_at).unwrap();
        SourcePairing::scan(&offer.qr(), offer.offer(), NOW).err()
    };
    // Đồng hồ máy mới chạy nhanh tới 15 phút thì vẫn ghép được.
    assert_eq!(scan(limit), None);
    assert_eq!(scan(limit + 1), Some(Error::Expired));
    assert_eq!(scan(u64::MAX), Some(Error::Expired));
}

#[test]
fn edited_handshake_messages_are_rejected() {
    let phone = new_phone();
    let first_len = 8 + 1120 + 48;
    let late = first_len - 60..first_len;
    for at in (0..first_len).step_by(37).chain(late) {
        let offer = offer(&phone);
        let (_, first) = SourcePairing::scan(&offer.qr(), offer.offer(), NOW).unwrap();
        assert_eq!(first.len(), first_len);
        assert!(offer.respond(&flipped(&first, at), NOW).is_err(), "{at}");
    }
    for at in 0..88 {
        let offer = offer(&phone);
        let (source, first) = SourcePairing::scan(&offer.qr(), offer.offer(), NOW).unwrap();
        let (_, reply) = offer.respond(&first, NOW).unwrap();
        assert!(
            source.read_reply(&flipped(&reply, at), NOW).is_err(),
            "{at}"
        );
    }
    let fixture = Fixture::new();
    for at in (0..1500).step_by(23) {
        let (source, destination) = pair(&phone);
        let outgoing = source
            .fixture_send(
                &fixture.owner,
                &fixture.source(),
                &account(&fixture.owner, &phone),
                NOW,
            )
            .unwrap();
        assert!(
            destination
                .receive(&flipped(&outgoing.message, at), &phone, NOW)
                .is_err()
        );
    }
}

/// Người chụp lén QR đóng vai máy cũ được, nhưng không cho ra được mã mà máy cũ
/// thật đang hiện, và máy cũ thật không ghép được nữa.
#[test]
fn a_photographed_qr_shows_a_different_code() {
    let phone = new_phone();
    let offer = offer(&phone);
    let qr = offer.qr();
    let public = offer.offer().to_vec();
    let (honest, _) = SourcePairing::scan(&qr, &public, NOW).unwrap();
    let (thief, thief_first) = SourcePairing::scan(&qr, &public, NOW).unwrap();
    let (destination, reply) = offer.respond(&thief_first, NOW).unwrap();
    assert_eq!(
        honest.read_reply(&reply, NOW).err(),
        Some(Error::Authentication)
    );
    let thief = thief.read_reply(&reply, NOW).unwrap();
    assert_eq!(thief.code(), destination.code());

    // Kẻ gửi bị lộ danh tính: app so khóa này với danh sách thiết bị tài khoản.
    let stranger = Fixture::new();
    let outgoing = thief
        .fixture_send(
            &stranger.owner,
            &stranger.source(),
            &account(&stranger.owner, &phone),
            NOW,
        )
        .unwrap();
    let received = destination.receive(&outgoing.message, &phone, NOW).unwrap();
    assert_eq!(received.source(), stranger.owner.public());
    let account = account(&Fixture::new().owner, &phone);
    assert_eq!(
        received.fixture_confirm(&account, NOW).err(),
        Some(Error::ContextMismatch)
    );
}

#[test]
fn a_vault_only_moves_within_the_account() {
    let (fixture, phone) = (Fixture::new(), new_phone());
    let (source, _) = pair(&phone);
    let known = account(&fixture.owner, &new_phone());
    assert_eq!(
        source
            .fixture_send(&fixture.owner, &fixture.source(), &known, NOW)
            .err(),
        Some(Error::ContextMismatch)
    );
}

#[test]
fn codes_differ_between_sessions() {
    let phone = new_phone();
    let codes: Vec<_> = (0..4).map(|_| pair(&phone).0.code().clone()).collect();
    for (i, code) in codes.iter().enumerate() {
        assert!(!codes[..i].contains(code));
    }
}

#[test]
fn a_final_message_belongs_to_one_session_and_one_phone() {
    let (fixture, phone) = (Fixture::new(), new_phone());
    let (source, _) = pair(&phone);
    let (_, other_session) = pair(&phone);
    let outgoing = source
        .fixture_send(
            &fixture.owner,
            &fixture.source(),
            &account(&fixture.owner, &phone),
            NOW,
        )
        .unwrap();
    assert_eq!(
        other_session.receive(&outgoing.message, &phone, NOW).err(),
        Some(Error::Authentication)
    );

    let (source, destination) = pair(&phone);
    let outgoing = source
        .fixture_send(
            &fixture.owner,
            &fixture.source(),
            &account(&fixture.owner, &phone),
            NOW,
        )
        .unwrap();
    assert_eq!(
        destination
            .receive(&outgoing.message, &new_phone(), NOW)
            .err(),
        Some(Error::ContextMismatch)
    );

    // Không tự chuyển cho chính mình.
    let same = DeviceIdentity::generate(device(1)).unwrap();
    let (source, destination) = pair(&same);
    let outgoing = source
        .fixture_send(
            &fixture.owner,
            &fixture.source(),
            &account(&fixture.owner, &same),
            NOW,
        )
        .unwrap();
    assert_eq!(
        destination.receive(&outgoing.message, &same, NOW).err(),
        Some(Error::ContextMismatch)
    );
}

#[test]
fn packages_reject_tampering_and_other_sessions() {
    let (fixture, phone) = (Fixture::new(), new_phone());
    let (outgoing, incoming) = transferred(&fixture, &phone);
    let (other, _) = transferred(&fixture, &phone);
    assert_eq!(
        incoming.open_package(&other.package).err(),
        Some(Error::Authentication)
    );
    for at in 0..outgoing.package.len() {
        assert!(
            incoming
                .open_package(&flipped(&outgoing.package, at))
                .is_err(),
            "byte {at}"
        );
    }
    assert!(incoming.open_package(&outgoing.package[1..]).is_err());
    assert!(
        incoming
            .open_package(&outgoing.package[..outgoing.package.len() - 1])
            .is_err()
    );
    incoming.open_package(&outgoing.package).unwrap();
}

#[test]
fn a_transfer_finishes_only_with_every_object_intact() {
    let (fixture, phone) = (Fixture::new(), new_phone());
    let (outgoing, incoming) = transferred(&fixture, &phone);
    let mut received = incoming.open_package(&outgoing.package).unwrap();
    let [(first, big), (second, small), (third, other)] = &fixture.files[..] else {
        unreachable!()
    };
    assert_eq!(small.len(), other.len());
    for at in [0, 143, big.len() / 2, big.len() - 1] {
        assert_eq!(
            received.verify_object(first, &flipped(big, at).as_slice()),
            Err(Error::Authentication)
        );
    }
    // Relay tráo hai tệp cùng độ dài, hoặc cắt đuôi.
    assert_eq!(
        received.verify_object(second, &other.as_slice()),
        Err(Error::Authentication)
    );
    assert_eq!(
        received.verify_object(first, &&big[..big.len() - 1]),
        Err(Error::LengthMismatch)
    );
    let stranger = FileId::new([0x77; 16]).unwrap();
    assert_eq!(
        received.verify_object(&stranger, &small.as_slice()),
        Err(Error::ContextMismatch)
    );
    received.verify_object(first, &big.as_slice()).unwrap();
    received.verify_object(second, &small.as_slice()).unwrap();
    assert_eq!(
        received.checklist().remaining().collect::<Vec<_>>(),
        [third]
    );
    assert_eq!(received.finish(&phone).err(), Some(Error::Incomplete));
}

#[test]
fn a_stored_session_resumes_only_on_the_same_phone() {
    let (fixture, phone) = (Fixture::new(), new_phone());
    let (outgoing, incoming) = transferred(&fixture, &phone);
    let wrap = DeviceWrapKey::generate(device(2)).unwrap();
    let stored = incoming.seal(&wrap).unwrap();
    let stored_identity = phone.seal(&wrap).unwrap();
    // Simulate app shutdown after SAS confirmation: only persisted ciphertext
    // and the synthetic hardware-backed wrapping material survive.
    let hardware = *wrap.expose_for_hardware();
    drop(incoming);
    drop(phone);
    drop(wrap);
    let wrap = DeviceWrapKey::from_hardware(device(2), &hardware).unwrap();
    let phone = DeviceIdentity::open(&stored_identity, &wrap).unwrap();

    let resumed = IncomingTransfer::open(&stored, &wrap, transfer_id(5)).unwrap();
    assert_eq!(resumed.terms(), &outgoing.terms);
    assert_eq!(resumed.source(), fixture.owner.public());
    let mut received = resumed.open_package(&outgoing.package).unwrap();
    for (file, bytes) in &fixture.files {
        received.verify_object(file, &bytes.as_slice()).unwrap();
    }
    let (_, receipt) = received.finish(&phone).unwrap();
    outgoing
        .terms
        .verify_receipt(&receipt, phone.public())
        .unwrap();

    assert!(IncomingTransfer::open(&stored, &wrap, transfer_id(6)).is_err());
    for other in [device(2), device(3)] {
        let other = DeviceWrapKey::generate(other).unwrap();
        assert!(IncomingTransfer::open(&stored, &other, transfer_id(5)).is_err());
    }
    for at in 0..stored.len() {
        assert!(IncomingTransfer::open(&flipped(&stored, at), &wrap, transfer_id(5)).is_err());
    }
}

#[test]
fn receipts_prove_one_transfer_by_one_phone() {
    let (fixture, phone) = (Fixture::new(), new_phone());
    let finish = |incoming: &IncomingTransfer, package: &[u8], who: &DeviceIdentity| {
        let mut received = incoming.open_package(package).unwrap();
        for (file, bytes) in &fixture.files {
            received.verify_object(file, &bytes.as_slice()).unwrap();
        }
        received.finish(who).map(|(_, receipt)| receipt)
    };
    let (outgoing, incoming) = transferred(&fixture, &phone);
    let receipt = finish(&incoming, &outgoing.package, &phone).unwrap();
    let terms = &outgoing.terms;
    terms.verify_receipt(&receipt, phone.public()).unwrap();
    for at in 0..receipt.len() {
        assert!(
            terms
                .verify_receipt(&flipped(&receipt, at), phone.public())
                .is_err()
        );
    }
    assert!(terms.verify_receipt(&receipt[1..], phone.public()).is_err());

    // Cùng ID thiết bị, khác khóa: máy bị cài lại hoặc server tráo khóa.
    let impostor = new_phone();
    assert_eq!(
        terms.verify_receipt(&receipt, impostor.public()),
        Err(Error::ContextMismatch)
    );
    assert_eq!(
        finish(&incoming, &outgoing.package, &impostor).err(),
        Some(Error::ContextMismatch)
    );

    // Server cấp lại ID phiên cho cùng két, cùng máy: biên nhận cũ vô dụng.
    let (again, _) = transferred(&fixture, &phone);
    assert_eq!(again.terms.transfer(), terms.transfer());
    assert_eq!(
        again.terms.verify_receipt(&receipt, phone.public()),
        Err(Error::ContextMismatch)
    );

    // Biên nhận của két cũ không chứng minh cho danh mục mới hơn.
    let later = Fixture::new();
    let (newer, _) = transferred(&later, &phone);
    assert_eq!(
        newer.terms.verify_receipt(&receipt, phone.public()),
        Err(Error::ContextMismatch)
    );
}

#[test]
fn terms_have_one_encoding_and_only_cover_vaults() {
    let (outgoing, _) = send(&Fixture::new(), &new_phone());
    let bytes = outgoing.terms.to_bytes();
    assert_eq!(Terms::from_bytes(&bytes).unwrap(), outgoing.terms);
    for at in 0..bytes.len() {
        if let Ok(terms) = Terms::from_bytes(&flipped(&bytes, at)) {
            assert_eq!(terms.to_bytes(), flipped(&bytes, at));
        }
    }
    assert!(Terms::from_bytes(&[bytes.as_slice(), &[0]].concat()).is_err());
    let kind = 8 + 16 + 32 + 32 + 8;
    let mut space = bytes;
    assert_eq!(space[kind], ContainerKind::Vault as u8);
    space[kind] = ContainerKind::Space as u8;
    assert_eq!(Terms::from_bytes(&space), Err(Error::Malformed));
}

/// Gói hỏng phải lộ ra ở máy còn giữ két.
#[test]
fn broken_vaults_are_refused_before_packing() {
    let (fixture, phone) = (Fixture::new(), new_phone());
    let refused = |source: &VaultSource<'_>| {
        let (pairing, _) = pair(&phone);
        let sent = pairing
            .fixture_send(
                &fixture.owner,
                source,
                &account(&fixture.owner, &phone),
                NOW,
            )
            .err();
        let password = seal_with_password(source.key, "fake", cost(), 1).unwrap();
        let recovery = RecoveryKey::generate()
            .unwrap()
            .seal_vault_key(source.key, 1)
            .unwrap();
        let slots = slots(&password, &recovery);
        assert_eq!(sent, backup::create(source, &slots, 1, NOW).err());
        sent
    };
    let good = fixture.source();
    let stranger = new_phone();
    let other_key = ContainerKey::generate(vault()).unwrap();
    let (_, other_metadata) = other_key.create_metadata_key().unwrap();
    assert!(
        refused(&VaultSource {
            signer: stranger.public(),
            ..good
        })
        .is_some()
    );
    assert!(
        refused(&VaultSource {
            key: &other_key,
            ..good
        })
        .is_some()
    );
    assert!(
        refused(&VaultSource {
            wrapped_metadata_key: &other_metadata,
            ..good
        })
        .is_some()
    );
    // Khóa siêu dữ liệu đúng nhưng khóa tệp thuộc két khác.
    assert!(
        refused(&VaultSource {
            key: &other_key,
            wrapped_metadata_key: &other_metadata,
            ..good
        })
        .is_some()
    );
    // Danh mục rỗng của epoch khác: không có khóa tệp nào để lộ ra sai lệch.
    let change = Change {
        scope: scope(ContainerKind::Vault, 9, 2),
        policy_version: 1,
        membership_version: 1,
        created_at: NOW,
    };
    let other_epoch = Manifest::sign(&fixture.owner, None, change, Vec::new()).unwrap();
    let other_anchor = anchor(&other_epoch, change.scope, &fixture.owner);
    assert!(
        refused(&VaultSource {
            manifest: &other_epoch,
            anchor: &other_anchor,
            ..good
        })
        .is_some()
    );
    // Danh mục có chữ ký thật nhưng không phải bản máy này đang giữ.
    let change = Change {
        scope: vault(),
        ..change
    };
    let stale = Manifest::sign(&fixture.owner, None, change, Vec::new()).unwrap();
    assert_eq!(
        refused(&VaultSource {
            manifest: &stale,
            ..good
        }),
        Some(Error::RolledBack)
    );
    // Đường này không bao giờ mang khóa space.
    let space = Fixture::in_scope(space(1));
    assert_eq!(
        pair(&phone)
            .0
            .fixture_send(
                &space.owner,
                &space.source(),
                &account(&space.owner, &phone),
                NOW
            )
            .err(),
        Some(Error::ContextMismatch)
    );
}

fn cost() -> PasswordCost {
    PasswordCost::new(19_456, 2, 1).unwrap()
}

fn slots<'a>(password: &'a [u8], recovery: &'a [u8]) -> BackupSlots<'a> {
    BackupSlots {
        password,
        password_version: 1,
        recovery,
        recovery_version: 1,
    }
}

struct Stored {
    fixture: Fixture,
    recovery: RecoveryKey,
    password_slot: Vec<u8>,
    recovery_slot: Vec<u8>,
}

impl Stored {
    fn new() -> Self {
        let fixture = Fixture::new();
        let recovery = RecoveryKey::generate().unwrap();
        Self {
            password_slot: seal_with_password(&fixture.key, "mật khẩu giả", cost(), 1).unwrap(),
            recovery_slot: recovery.seal_vault_key(&fixture.key, 1).unwrap(),
            fixture,
            recovery,
        }
    }

    fn slots(&self) -> BackupSlots<'_> {
        slots(&self.password_slot, &self.recovery_slot)
    }

    fn backup(&self, version: u64) -> Vec<u8> {
        backup::create(&self.fixture.source(), &self.slots(), version, NOW).unwrap()
    }
}

#[test]
fn a_backup_opens_with_the_password_or_the_recovery_key() {
    let stored = Stored::new();
    let bytes = stored.backup(3);
    let backup = Backup::read(&bytes, vault().id()).unwrap();
    assert_eq!((backup.version(), backup.created_at()), (3, NOW));
    for opened in [
        backup.open_with_password("mật khẩu giả", 0).unwrap(),
        backup.open_with_recovery_key(&stored.recovery, 3).unwrap(),
    ] {
        assert_eq!(opened.manifest.entries().len(), 3);
        let mut checklist = opened.checklist();
        assert_eq!(checklist.finish(), Err(Error::Incomplete));
        for (file, bytes) in &stored.fixture.files {
            checklist.verify(file, &bytes.as_slice()).unwrap();
            // Kiểm hai lần một tệp không bù cho tệp khác.
            assert!(checklist.verify(file, &bytes.as_slice()).is_err());
        }
        checklist.finish().unwrap();
    }
}

#[test]
fn backups_reject_wrong_secrets_vaults_and_rollback() {
    let stored = Stored::new();
    let bytes = stored.backup(3);
    let backup = Backup::read(&bytes, vault().id()).unwrap();
    assert_eq!(
        backup.open_with_password("sai", 0).err(),
        Some(Error::Authentication)
    );
    let stranger = RecoveryKey::generate().unwrap();
    assert_eq!(
        backup.open_with_recovery_key(&stranger, 0).err(),
        Some(Error::Authentication)
    );
    assert_eq!(
        backup.open_with_recovery_key(&stored.recovery, 4).err(),
        Some(Error::RolledBack)
    );
    let bloated = vec![0; backup::MAX_BACKUP_LEN + 1];
    assert_eq!(
        Backup::read(&bloated, vault().id()).err(),
        Some(Error::LimitExceeded)
    );
    let other = ContainerId::new([0x55; 16]).unwrap();
    assert_eq!(
        Backup::read(&bytes, other).err(),
        Some(Error::ContextMismatch)
    );
    assert!(backup::create(&stored.fixture.source(), &stored.slots(), 0, NOW).is_err());
    let mut unnumbered = bytes.clone();
    unnumbered[33..41].fill(0);
    assert_eq!(
        Backup::read(&unnumbered, vault().id()).err(),
        Some(Error::Malformed)
    );
}

#[test]
fn every_byte_of_a_backup_is_authenticated() {
    let stored = Stored::new();
    let bytes = stored.backup(3);
    let open = |bytes: &[u8]| {
        Backup::read(bytes, vault().id())
            .and_then(|b| b.open_with_recovery_key(&stored.recovery, 0))
            .map(drop)
    };
    open(&bytes).unwrap();
    for at in 0..bytes.len() {
        assert!(open(&flipped(&bytes, at)).is_err(), "byte {at}");
    }
    for len in (0..bytes.len()).step_by(41) {
        assert!(open(&bytes[..len]).is_err());
    }
    assert!(open(&[bytes.as_slice(), &[0]].concat()).is_err());
}

/// Kho lưu trữ ghép khe mật khẩu cũ vào bản mới để mật khẩu cũ mở được dữ liệu mới.
#[test]
fn an_old_password_slot_cannot_be_moved_into_a_new_backup() {
    let mut stored = Stored::new();
    let old = stored.backup(1);
    stored.password_slot = seal_with_password(&stored.fixture.key, "mới", cost(), 1).unwrap();
    let new = stored.backup(2);
    let slot = 8 + 25 + 32;
    let end = slot + stored.password_slot.len();
    assert_eq!(new[slot..end], stored.password_slot);
    let mut spliced = new.clone();
    spliced[slot..end].copy_from_slice(&old[slot..end]);
    let open = |bytes: &[u8], password: &str| {
        Backup::read(bytes, vault().id())
            .unwrap()
            .open_with_password(password, 0)
            .map(drop)
    };
    assert_eq!(open(&spliced, "mật khẩu giả"), Err(Error::Authentication));
    assert_eq!(open(&new, "mật khẩu giả"), Err(Error::Authentication));
    open(&new, "mới").unwrap();
}

#[test]
fn a_backup_refuses_slots_of_the_wrong_shape() {
    let stored = Stored::new();
    let (password, recovery) = (&stored.password_slot, &stored.recovery_slot);
    for slots in [
        slots(&password[1..], recovery),
        slots(password, &recovery[1..]),
        slots(recovery, password),
    ] {
        assert_eq!(
            backup::create(&stored.fixture.source(), &slots, 1, NOW).err(),
            Some(Error::Malformed)
        );
    }
}

#[test]
fn a_backup_of_a_space_is_refused_on_read() {
    let stored = Stored::new();
    let mut bytes = stored.backup(1);
    assert_eq!(bytes[8], ContainerKind::Vault as u8);
    bytes[8] = ContainerKind::Space as u8;
    let id = scope(ContainerKind::Space, 9, 1).id();
    assert_eq!(Backup::read(&bytes, id).err(), Some(Error::ContextMismatch));
}

/// FR-02a: gói không quá dung lượng két + 5% + 16 MiB.
#[test]
fn packaging_stays_within_the_transfer_allowance() {
    let (outgoing, _) = send(&Fixture::new(), &new_phone());
    let extra = outgoing.package.len() + outgoing.message.len();
    // Khoảng 1 KiB cho mỗi tệp và 3 KiB cố định.
    assert!(extra < 3 * 1024 + 3 * 1024, "{extra}");
}

#[test]
fn a_larger_vault_still_fits_in_a_package_and_a_backup() {
    let sizes: Vec<_> = (1..=60).map(|id| (id, 10)).collect();
    let fixture = Fixture::with_files(vault(), &sizes);
    let (outgoing, incoming) = transferred(&fixture, &new_phone());
    let received = incoming.open_package(&outgoing.package).unwrap();
    assert_eq!(received.checklist().remaining().len(), 60);
    let recovery = RecoveryKey::generate().unwrap();
    let password = seal_with_password(&fixture.key, "fake", cost(), 1).unwrap();
    let slot = recovery.seal_vault_key(&fixture.key, 1).unwrap();
    let head = backup::create(&fixture.source(), &slots(&password, &slot), 1, NOW).unwrap();
    let opened = Backup::read(&head, vault().id())
        .unwrap()
        .open_with_recovery_key(&recovery, 0)
        .unwrap();
    assert_eq!(opened.checklist().remaining().len(), 60);
}

#[test]
fn v4_confirmation_is_explicit_once_and_binds_selected_source() {
    let (fixture, phone) = (Fixture::new(), new_phone());
    let known = account(&fixture.owner, &phone);
    let (mut source, destination) = pair(&phone);
    let shown = destination.code().as_str().to_owned();
    assert_eq!(
        source
            .confirm_screen("wrong displayed code", fixture.owner.public(), NOW)
            .err(),
        Some(Error::Authentication)
    );
    let proof = source
        .confirm_screen(&shown, fixture.owner.public(), NOW)
        .unwrap();
    assert_eq!(
        source
            .confirm_screen(&shown, fixture.owner.public(), NOW)
            .err(),
        Some(Error::ContextMismatch)
    );
    let outgoing = source
        .send(&fixture.owner, &fixture.source(), &known, proof, NOW)
        .unwrap();
    let mut incoming = destination.receive(&outgoing.message, &phone, NOW).unwrap();
    let wrong = DeviceIdentity::generate(device(3)).unwrap();
    let mut multiple = known.to_vec();
    multiple.push(wrong.public().clone());
    assert!(multiple.contains(wrong.public()));
    assert_eq!(
        incoming.confirm_screen(&shown, wrong.public(), NOW).err(),
        Some(Error::ContextMismatch)
    );
    assert_eq!(
        incoming
            .confirm_screen("wrong displayed code", fixture.owner.public(), NOW)
            .err(),
        Some(Error::Authentication)
    );
    let proof = incoming
        .confirm_screen(&shown, fixture.owner.public(), NOW)
        .unwrap();
    assert_eq!(
        incoming
            .confirm_screen(&shown, fixture.owner.public(), NOW)
            .err(),
        Some(Error::ContextMismatch)
    );
    assert!(incoming.confirm(&multiple, proof, NOW).is_ok());
}
#[test]
fn v4_source_consent_rejects_other_transcript_source_and_clock() {
    let (fixture, phone) = (Fixture::new(), new_phone());
    let known = account(&fixture.owner, &phone);
    let (mut a, _) = pair(&phone);
    let (mut b, _) = pair(&phone); // same transfer ID, independent transcript
    let shown = a.code().as_str().to_owned();
    let proof = a
        .confirm_screen(&shown, fixture.owner.public(), NOW)
        .unwrap();
    let shown = b.code().as_str().to_owned();
    let _ = b
        .confirm_screen(&shown, fixture.owner.public(), NOW)
        .unwrap();
    assert_eq!(
        b.send(&fixture.owner, &fixture.source(), &known, proof, NOW)
            .err(),
        Some(Error::ContextMismatch)
    );
    let (mut a, _) = pair(&phone);
    let shown = a.code().as_str().to_owned();
    let different = DeviceIdentity::generate(device(1)).unwrap();
    let proof = a.confirm_screen(&shown, different.public(), NOW).unwrap();
    assert_eq!(
        a.send(&fixture.owner, &fixture.source(), &known, proof, NOW)
            .err(),
        Some(Error::ContextMismatch)
    );
    let (mut a, _) = pair(&phone);
    let shown = a.code().as_str().to_owned();
    let proof = a
        .confirm_screen(&shown, fixture.owner.public(), NOW + 1)
        .unwrap();
    assert_eq!(
        a.send(&fixture.owner, &fixture.source(), &known, proof, NOW)
            .err(),
        Some(Error::ContextMismatch)
    );
}
#[test]
fn v4_receive_consent_rejects_other_transcript_and_expiry() {
    let (fixture, phone) = (Fixture::new(), new_phone());
    let known = account(&fixture.owner, &phone);
    let (_, mut a) = send(&fixture, &phone);
    let (_, mut b) = send(&fixture, &phone);
    let shown = a.code().as_str().to_owned();
    let proof = a
        .confirm_screen(&shown, fixture.owner.public(), NOW)
        .unwrap();
    let shown = b.code().as_str().to_owned();
    let _ = b
        .confirm_screen(&shown, fixture.owner.public(), NOW)
        .unwrap();
    assert_eq!(
        b.confirm(&known, proof, NOW).err(),
        Some(Error::ContextMismatch)
    );
    let (_, mut a) = send(&fixture, &phone);
    let shown = a.code().as_str().to_owned();
    let end = NOW + PAIRING_SECONDS;
    assert_eq!(
        a.confirm_screen(&shown, fixture.owner.public(), end).err(),
        Some(Error::Expired)
    );
    let proof = a
        .confirm_screen(&shown, fixture.owner.public(), end - 1)
        .unwrap();
    assert_eq!(a.confirm(&known, proof, end).err(), Some(Error::Expired));
    let (_, mut a) = send(&fixture, &phone);
    let shown = a.code().as_str().to_owned();
    let proof = a
        .confirm_screen(&shown, fixture.owner.public(), NOW + 1)
        .unwrap();
    assert_eq!(
        a.confirm(&known, proof, NOW).err(),
        Some(Error::ContextMismatch)
    );
}
