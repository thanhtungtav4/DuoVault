//! Raw synthetic device material, separate signature and KEM boundaries.
use super::*;
use crate::file::ContentSuite;
use crate::h5_exposure::{Fixture, device, scope};

// This helper models possession of an isolated KEM private key. It parses
// an actual production-generated grant and calls the very same HPKE reader;
// no fabricated ciphertext or reimplemented cryptographic primitive.
fn raw_open(grant: &[u8], kem: &HpkePrivateKey) -> Result<ContainerKey, Error> {
    let (signed, _) = grant
        .split_at_checked(
            grant
                .len()
                .checked_sub(SIGNATURE_LEN)
                .ok_or(Error::Malformed)?,
        )
        .ok_or(Error::Malformed)?;
    let mut input = Reader::new(signed);
    let header = GrantHeader::decode(&mut input)?;
    let encapsulated = input.take(ENCAPSULATED_LEN)?;
    let ciphertext = input.take(SEALED_KEY_LEN)?;
    input.end()?;
    let info = [GRANT_LABEL, header.encode().as_slice()].concat();
    let plain = Zeroizing::new(
        hpke()?
            .open(encapsulated, kem, &info, &[], ciphertext, None, None, None)
            .map_err(|_| Error::Authentication)?,
    );
    ContainerKey::from_slice(header.scope, &plain)
}

// Deliberate synthetic owner views, including the compromised signer case.
// The new gate checks typed context, not the provenance of a caller's roster.
fn fixture_grant(
    issuer: &DeviceIdentity,
    key: &ContainerKey,
    recipient: &DevicePublicKeys,
    version: u64,
) -> Vec<u8> {
    let current = MemberGrantSnapshot::from_owner_view(
        key.scope(),
        version,
        issuer.public(),
        recipient,
        GrantMemberStatus::Active,
    );
    issuer.grant(key, recipient, version, &current).unwrap()
}

#[test]
fn h5_signing_seed_and_kem_seed_have_distinct_blast_radius() {
    let sign_seed = Secret::generate().unwrap();
    let kem_seed = Secret::generate().unwrap();
    let recipient = DeviceIdentity::derive(
        device(2),
        &sign_seed,
        Secret::from_slice(kem_seed.expose()).unwrap(),
    )
    .unwrap();
    let sign_only = DeviceIdentity::derive(
        device(2),
        &Secret::from_slice(sign_seed.expose()).unwrap(),
        Secret::generate().unwrap(),
    )
    .unwrap();
    let kem_only = DeviceIdentity::derive(
        device(2),
        &Secret::generate().unwrap(),
        Secret::from_slice(kem_seed.expose()).unwrap(),
    )
    .unwrap();
    let other = DeviceIdentity::generate(device(3)).unwrap();
    let issuer = DeviceIdentity::generate(device(1)).unwrap();
    let (isolated_kem, _) = derive_kem(&Secret::from_slice(kem_seed.expose()).unwrap()).unwrap();
    let fake_message = b"synthetic H5 signing witness";
    let label = b"h5/test-only/identity";
    assert!(
        recipient
            .public()
            .verify(label, fake_message, &sign_only.sign(label, fake_message))
            .is_ok()
    );
    assert!(
        recipient
            .public()
            .verify(label, fake_message, &kem_only.sign(label, fake_message))
            .is_err()
    );
    assert!(
        other
            .public()
            .verify(label, fake_message, &sign_only.sign(label, fake_message))
            .is_err()
    );
    let fixtures = [
        Fixture::new(scope(ContainerKind::Space, 6, 1), ContentSuite::Aes256Gcm),
        Fixture::new(scope(ContainerKind::Space, 6, 2), ContentSuite::Aes256Gcm),
        Fixture::new(scope(ContainerKind::Space, 6, 3), ContentSuite::Aes256Gcm),
        Fixture::new(scope(ContainerKind::Space, 7, 1), ContentSuite::Aes256Gcm),
    ];
    let ungranted = Fixture::new(scope(ContainerKind::Space, 6, 4), ContentSuite::Aes256Gcm);
    let vault = Fixture::new(scope(ContainerKind::Vault, 8, 1), ContentSuite::Aes256Gcm);
    for f in &fixtures {
        let addressed = fixture_grant(&issuer, &f.key, recipient.public(), 7);
        let not_addressed = fixture_grant(&issuer, &f.key, other.public(), 7);
        f.prove_opens(
            &recipient
                .accept_grant(&addressed, f.key.scope(), 7, issuer.public())
                .unwrap()
                .key,
        );
        // Complete identity API rejects a mismatched signing fingerprint; raw KEM still decrypts.
        assert!(
            kem_only
                .accept_grant(&addressed, f.key.scope(), 7, issuer.public())
                .is_err()
        );
        assert!(raw_open(&addressed, &sign_only.kem).is_err());
        let decrypted = raw_open(&addressed, &isolated_kem).unwrap();
        f.prove_opens(&decrypted);
        assert!(raw_open(&not_addressed, &isolated_kem).is_err());
        ungranted.prove_other_material_denied(decrypted.expose());
        vault.prove_other_material_denied(decrypted.expose());
    }
    // Signing compromise permits a valid grant signature for chosen fake material,
    // but does not confer independent genuine epoch key or server authority.
    let genuine = &fixtures[0];
    let chosen = ContainerKey::generate(genuine.key.scope()).unwrap();
    let signed = fixture_grant(&sign_only, &chosen, other.public(), 7);
    let accepted = other
        .accept_grant(&signed, genuine.key.scope(), 7, recipient.public())
        .unwrap();
    assert!(accepted.key.expose() == chosen.expose());
    genuine.prove_other_material_denied(accepted.key.expose());
    let wrong_signer = fixture_grant(&kem_only, &chosen, other.public(), 7);
    assert!(
        other
            .accept_grant(&wrong_signer, genuine.key.scope(), 7, recipient.public())
            .is_err()
    );
}

#[test]
fn h5_authenticated_identity_inner_reader_properties() {
    let identity = DeviceIdentity::generate(device(4)).unwrap();
    let wrap = DeviceWrapKey::generate(device(4)).unwrap();
    let label = identity_label(wrap.device()).unwrap();
    let raw = identity.seal(&wrap).unwrap();
    let seed = sealed::open(wrap.expose_for_hardware(), &label, &raw).unwrap();
    let mut checked = 0;
    crate::parser_cases::exercise(&seed, |candidate| {
        checked += 1;
        let raw = sealed::seal(wrap.expose_for_hardware(), &label, candidate).unwrap();
        if let Ok(opened) = DeviceIdentity::open(&raw, &wrap) {
            // Valid changes to the signing seed are structural acceptance, not proof of trusted origin.
            let again = opened.seal(&wrap).unwrap();
            let plain = sealed::open(wrap.expose_for_hardware(), &label, &again).unwrap();
            assert!(plain.as_slice() == candidate);
        }
    });
    assert_eq!(checked, 263);
}
