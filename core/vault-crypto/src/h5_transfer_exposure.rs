use super::*;
use crate::file::ContentSuite;
use crate::h5_exposure::{Fixture, device, scope};

#[test]
fn h5_package_key_is_session_specific_but_recovers_vmk_material() {
    let vault = Fixture::new(scope(ContainerKind::Vault, 15, 1), ContentSuite::Aes256Gcm);
    let other = Fixture::new(scope(ContainerKind::Vault, 16, 1), ContentSuite::Aes256Gcm);
    let later = Fixture::new(scope(ContainerKind::Vault, 15, 2), ContentSuite::Aes256Gcm);
    let phone = DeviceIdentity::generate(device(5)).unwrap();
    // Same transfer ID, different handshake transcript and random package key.
    let session1 = Session {
        transfer: TransferId::new([21; 16]).unwrap(),
        handshake_hash: crate::random().unwrap(),
    };
    let session2 = Session {
        transfer: session1.transfer,
        handshake_hash: crate::random().unwrap(),
    };
    let key1 = Secret::generate().unwrap();
    let key2 = Secret::generate().unwrap();
    let (terms1, package1) = pack(&key1, session1, phone.public(), &vault.source()).unwrap();
    let (terms2, package2) = pack(&key2, session2, phone.public(), &vault.source()).unwrap();
    let (terms_other, package_other) =
        pack(&key2, session2, phone.public(), &other.source()).unwrap();
    let captured = |terms: Terms| {
        IncomingTransfer::new(
            Secret::from_slice(key1.expose()).unwrap(),
            terms,
            vault.identity.public().clone(),
        )
    };
    let received = captured(terms1.clone()).open_package(&package1).unwrap();
    // Ciphertext confidentiality is already lost without an application-level promote.
    vault.prove_opens(&received.vault.key);
    other.prove_other_material_denied(received.vault.key.expose());
    later.prove_other_material_denied(received.vault.key.expose());
    assert!(captured(terms1.clone()).open_package(&package2).is_err());
    assert!(captured(terms2.clone()).open_package(&package2).is_err());
    assert!(captured(terms_other).open_package(&package_other).is_err());
    let correct = IncomingTransfer::new(
        Secret::from_slice(key2.expose()).unwrap(),
        terms2,
        vault.identity.public().clone(),
    );
    vault.prove_opens(&correct.open_package(&package2).unwrap().vault.key);
    // Hardware wrap of the incoming state is another exposure path to package key.
    let wrap = DeviceWrapKey::generate(phone.public().device()).unwrap();
    let wrong = DeviceWrapKey::generate(phone.public().device()).unwrap();
    let state = captured(terms1).seal(&wrap).unwrap();
    let stolen =
        DeviceWrapKey::from_hardware(phone.public().device(), wrap.expose_for_hardware()).unwrap();
    let renewed = IncomingTransfer::open(&state, &stolen, session1.transfer).unwrap();
    vault.prove_opens(&renewed.open_package(&package1).unwrap().vault.key);
    assert!(IncomingTransfer::open(&state, &wrong, session1.transfer).is_err());
}

#[test]
fn h5_authenticated_incoming_state_inner_reader_properties() {
    let fixture = Fixture::new(scope(ContainerKind::Vault, 19, 1), ContentSuite::Aes256Gcm);
    let receiver = DeviceIdentity::generate(device(5)).unwrap();
    let wrap = DeviceWrapKey::generate(device(5)).unwrap();
    let session = Session {
        transfer: TransferId::new([25; 16]).unwrap(),
        handshake_hash: crate::random().unwrap(),
    };
    let key = Secret::generate().unwrap();
    let (terms, _) = pack(&key, session, receiver.public(), &fixture.source()).unwrap();
    let state = IncomingTransfer::new(
        Secret::from_slice(key.expose()).unwrap(),
        terms.clone(),
        fixture.identity.public().clone(),
    );
    let label = state_label(wrap.device(), session.transfer).unwrap();
    let raw = state.seal(&wrap).unwrap();
    let seed = sealed::open(wrap.expose_for_hardware(), &label, &raw).unwrap();
    let mut checked = 0;
    crate::parser_cases::exercise(&seed, |candidate| {
        checked += 1;
        let raw = sealed::seal(wrap.expose_for_hardware(), &label, candidate).unwrap();
        if let Ok(opened) = IncomingTransfer::open(&raw, &wrap, session.transfer) {
            // Canonical parsed terms may be altered if the wrapping key is compromised.
            let again = opened.seal(&wrap).unwrap();
            let actual_label = state_label(wrap.device(), opened.terms().transfer()).unwrap();
            let plain = sealed::open(wrap.expose_for_hardware(), &actual_label, &again).unwrap();
            assert!(plain.as_slice() == candidate);
        }
    });
    assert_eq!(checked, 263);
}

#[test]
fn h5_characterize_incoming_state_wrapped_under_mismatched_transfer_label() {
    // Narrow source finding using an already compromised synthetic wrap key;
    // not an assertion of remote authorization or a production fix.
    let fixture = Fixture::new(scope(ContainerKind::Vault, 19, 1), ContentSuite::Aes256Gcm);
    let receiver = DeviceIdentity::generate(device(5)).unwrap();
    let wrap = DeviceWrapKey::generate(device(5)).unwrap();
    let session = Session {
        transfer: TransferId::new([26; 16]).unwrap(),
        handshake_hash: crate::random().unwrap(),
    };
    let key = Secret::generate().unwrap();
    let (terms, package) = pack(&key, session, receiver.public(), &fixture.source()).unwrap();
    let other = TransferId::new([27; 16]).unwrap();
    let state = IncomingTransfer::new(key, terms, fixture.identity.public().clone());
    let raw = state.seal(&wrap).unwrap();
    let true_label = state_label(wrap.device(), session.transfer).unwrap();
    let plain = sealed::open(wrap.expose_for_hardware(), &true_label, &raw).unwrap();
    let other_label = state_label(wrap.device(), other).unwrap();
    let rewrapped = sealed::seal(wrap.expose_for_hardware(), &other_label, &plain).unwrap();
    let opened = IncomingTransfer::open(&rewrapped, &wrap, other).unwrap();
    assert_eq!(opened.terms().transfer(), session.transfer);
    assert_ne!(opened.terms().transfer(), other);
    // Caller asked for other label, but opened state can still read the original synthetic package.
    let actual = opened.open_package(&package).unwrap();
    fixture.prove_opens(&actual.vault.key);
    println!(
        "H5 finding: with matching raw wrap key, authenticated state inner transfer ID is not compared to supplied label transfer ID"
    );
}
