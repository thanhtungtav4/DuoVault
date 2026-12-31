//! Ghép cặp và chuyển két: DVQR, DVP1–3, gói két, biên nhận và trạng thái máy nhận.
//! Mỗi lượt sửa đúng một tin của một phiên thật; tin nào bị sửa cũng phải bị từ chối.
use super::{Fixture, edited, fixture};
use duovault_vault_crypto::grant::{DeviceIdentity, DevicePublicKeys};
use duovault_vault_crypto::pairing::{PairingOffer, SourcePairing};
use duovault_vault_crypto::slots::DeviceWrapKey;
use duovault_vault_crypto::transfer::{IncomingTransfer, OutgoingTransfer};
use duovault_vault_crypto::vault::VaultSource;
use duovault_vault_crypto::{DeviceId, TransferId};
use std::sync::OnceLock;

pub const KINDS: u8 = 7;
pub const NAMES: [[&str; 2]; KINDS as usize] = [
    ["qr", "qr_one_bit"],
    ["first", "first_one_bit"],
    ["reply", "reply_one_bit"],
    ["final", "final_one_bit"],
    ["package", "package_one_bit"],
    ["receipt", "receipt_one_bit"],
    ["incoming", "incoming_one_bit"],
];
const NOW: u64 = 1_800_000_000;

struct Done {
    phone: DeviceIdentity,
    wrap: DeviceWrapKey,
    outgoing: OutgoingTransfer,
    incoming: IncomingTransfer,
    sealed: Vec<u8>,
    receipt: Vec<u8>,
}

fn transfer() -> TransferId {
    TransferId::new([5; 16]).expect("synthetic ID")
}

fn account(f: &Fixture, phone: &DeviceIdentity) -> [DevicePublicKeys; 2] {
    [f.owner.public().clone(), phone.public().clone()]
}

/// Trả hai đầu của phiên khi mọi tin đều nguyên vẹn, hoặc `None` khi tin bị sửa
/// đã bị từ chối ở đúng bước nhận nó.
fn handshake(
    phone: &DeviceIdentity,
    kind: u8,
    edits: &[u8],
) -> Option<(OutgoingTransfer, IncomingTransfer)> {
    let f = fixture();
    let source = VaultSource {
        key: &f.vault.key,
        wrapped_metadata_key: &f.vault.wrapped_metadata_key,
        manifest: &f.vault.signed_manifest,
        signer: &f.vault.signer,
        anchor: &f.vault.anchor,
    };
    let change = |step: u8, valid: &[u8]| {
        let bytes = edited(valid, if step == kind { edits } else { &[] });
        let intact = bytes == valid;
        (bytes, intact)
    };
    let offer = PairingOffer::create(phone, transfer(), NOW).expect("synthetic offer");
    let (qr, qr_intact) = change(0, &offer.qr());
    // Bí mật trong QR chỉ lộ sai ở bước sau: máy cũ không tự biết mình quét nhầm.
    let scanned = SourcePairing::scan(&qr, offer.offer(), NOW);
    assert!(!qr_intact || scanned.is_ok());
    let (scanned, first) = scanned.ok()?;
    let (first, intact) = change(1, &first);
    let answered = offer.respond(&first, NOW);
    assert_eq!(answered.is_ok(), intact && qr_intact);
    let (destination, reply) = answered.ok()?;
    let (reply, intact) = change(2, &reply);
    let verified = scanned.read_reply(&reply, NOW);
    assert_eq!(verified.is_ok(), intact);
    let mut verified = verified.ok()?;
    assert_eq!(verified.code(), destination.code());
    let shown = verified.code().as_str().to_owned();
    let proof = verified
        .confirm_screen(destination.code().as_str(), f.owner.public(), NOW)
        .expect("synthetic screen confirmation");
    let outgoing = verified
        .send(&f.owner, &source, &account(f, phone), proof, NOW)
        .expect("synthetic transfer");
    let (last, intact) = change(3, &outgoing.message);
    let received = destination.receive(&last, phone, NOW);
    assert_eq!(received.is_ok(), intact);
    let mut incoming = received.ok()?;
    let proof = incoming
        .confirm_screen(&shown, f.owner.public(), NOW)
        .expect("synthetic screen confirmation");
    let incoming = incoming
        .confirm(&account(f, phone), proof, NOW)
        .expect("synthetic confirmation");
    Some((outgoing, incoming))
}

fn done() -> &'static Done {
    static DONE: OnceLock<Done> = OnceLock::new();
    DONE.get_or_init(|| {
        let f = fixture();
        let device = DeviceId::new([2; 16]).expect("synthetic ID");
        let phone = DeviceIdentity::generate(device).expect("synthetic identity");
        let wrap = DeviceWrapKey::generate(device).expect("synthetic wrap key");
        let (outgoing, incoming) = handshake(&phone, KINDS, &[]).expect("intact handshake");
        let sealed = incoming.seal(&wrap).expect("synthetic state");
        let mut received = incoming
            .open_package(&outgoing.package)
            .expect("synthetic package");
        let object = super::hex(&f.raw["vault_object"]);
        let file = f.vault.manifest.entries()[0].file.file;
        received
            .verify_object(&file, &object.as_slice())
            .expect("synthetic object");
        let (_, receipt) = received.finish(&phone).expect("synthetic receipt");
        Done {
            phone,
            wrap,
            outgoing,
            incoming,
            sealed,
            receipt,
        }
    })
}

pub fn run(input: &[u8]) {
    let Some((&tag, edits)) = input.split_first() else {
        return;
    };
    let d = done();
    match tag % KINDS {
        4 => {
            let bytes = edited(&d.outgoing.package, edits);
            let opened = d.incoming.open_package(&bytes);
            assert_eq!(opened.is_ok(), bytes == d.outgoing.package);
        }
        5 => {
            let bytes = edited(&d.receipt, edits);
            let checked = d.outgoing.terms.verify_receipt(&bytes, d.phone.public());
            assert_eq!(checked.is_ok(), bytes == d.receipt);
        }
        6 => {
            let bytes = edited(&d.sealed, edits);
            let opened = IncomingTransfer::open(&bytes, &d.wrap, transfer());
            assert_eq!(opened.is_ok(), bytes == d.sealed);
        }
        step => {
            let _ = handshake(&d.phone, step, edits);
        }
    }
}
