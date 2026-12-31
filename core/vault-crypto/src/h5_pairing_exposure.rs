use super::*;
use crate::ContainerKind;
use crate::file::ContentSuite;
use crate::h5_exposure::{Fixture, NOW, device, scope};

#[test]
fn h5_copied_qr_does_not_open_honest_transport() {
    let fixture = Fixture::new(scope(ContainerKind::Vault, 17, 1), ContentSuite::Aes256Gcm);
    let receiver = DeviceIdentity::generate(device(5)).unwrap();
    let tid = TransferId::new([18; 16]).unwrap();
    let offer = PairingOffer::create(&receiver, tid, NOW).unwrap();
    let copied = offer.qr();
    let (honest, first) = SourcePairing::scan(&copied, offer.offer(), NOW).unwrap();
    let (second_scan, first_other) = SourcePairing::scan(&copied, offer.offer(), NOW).unwrap();
    assert_ne!(first, first_other); // QR access itself permits creating a distinct scan.
    let other_offer = PairingOffer::create(&receiver, tid, NOW).unwrap();
    assert!(SourcePairing::scan(&copied, other_offer.offer(), NOW).is_err());
    let (mut destination, reply) = offer.respond(&first, NOW).unwrap();
    assert!(second_scan.read_reply(&reply, NOW).is_err());
    let mut verified = honest.read_reply(&reply, NOW).unwrap();
    assert_eq!(verified.code(), destination.code());
    let account = [fixture.identity.public().clone(), receiver.public().clone()];
    let consent = verified
        .confirm_screen(destination.code().as_str(), fixture.identity.public(), NOW)
        .unwrap();
    let outgoing = verified
        .send(&fixture.identity, &fixture.source(), &account, consent, NOW)
        .unwrap();
    // Possession of an actual live TransportState models that session's
    // decryption capability; Snow does not expose a raw traffic key here.
    let (other_source, other_first) =
        SourcePairing::scan(&other_offer.qr(), other_offer.offer(), NOW).unwrap();
    let (mut other_destination, other_reply) = other_offer.respond(&other_first, NOW).unwrap();
    let mut other_verified = other_source.read_reply(&other_reply, NOW).unwrap();
    let consent = other_verified
        .confirm_screen(
            other_destination.code().as_str(),
            fixture.identity.public(),
            NOW,
        )
        .unwrap();
    let other_out = other_verified
        .send(&fixture.identity, &fixture.source(), &account, consent, NOW)
        .unwrap();
    let body = begin(&outgoing.message, FINAL_MAGIC).unwrap().rest();
    let mut plain = Zeroizing::new(vec![0; body.len()]);
    assert!(
        other_destination
            .channel
            .read_message(body, &mut plain)
            .is_err()
    );
    let len = destination.channel.read_message(body, &mut plain).unwrap();
    let (signed, _sig) = plain[..len].split_at(FINAL_BODY_LEN);
    let mut input = Reader::new(signed);
    let key = Secret::from_slice(input.take(32).unwrap()).unwrap();
    let terms = Terms::from_bytes(input.take(Terms::ENCODED_LEN).unwrap()).unwrap();
    let sender = DevicePublicKeys::from_bytes(input.rest()).unwrap();
    let state = IncomingTransfer::new(key, terms, sender);
    assert!(state.open_package(&outgoing.package).is_ok());
    assert!(state.open_package(&other_out.package).is_err());
    // Does not imply actual human confirmation, application promote, or memory erasure.
}
