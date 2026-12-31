//! Finite negative controls on synthetic sessions. The copies below are
//! taken from pairing.rs on V0 base, not linked in normal builds; only the
//! named guard(s) differ. Attacks are exercised against both real and copy.
//! No public interfaces are added and no source mutation is needed.
use super::tests::Owner;
use super::*;
use crate::DeviceId;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Skip {
    Transfer,
    Session,
    Destination,
    Signature,
    CrossSession,
}

fn scan_qr_copy(
    qr: &[u8],
    offer: &[u8],
    now: u64,
    ephemeral: Option<&[u8; 32]>,
    wrong_hash: bool,
) -> Result<(SourcePairing, Vec<u8>), Error> {
    let mut input = begin(qr, QR_MAGIC)?;
    let transfer = TransferId::new(input.array()?)?;
    let expected: [u8; 32] = input.array()?;
    let secret = Secret::from_slice(input.rest())?;
    let offer_hash = hash(OFFER_HASH_LABEL, offer);
    // Existential-control copy uses an intentionally wrong commitment.
    if wrong_hash && !bool::from(hash(OFFER_HASH_LABEL, &offer_hash).ct_eq(&expected)) {
        return Err(Error::Authentication);
    }
    let (body, signature) = offer
        .split_at_checked(OFFER_BODY_LEN)
        .ok_or(Error::Malformed)?;
    let mut input = begin(body, OFFER_MAGIC)?;
    if TransferId::new(input.array()?)? != transfer {
        return Err(Error::ContextMismatch);
    }
    let expires_at = input.u64()?;
    let commitment = input.array()?;
    let destination = DevicePublicKeys::from_bytes(input.take(DevicePublicKeys::ENCODED_LEN)?)?;
    destination.verify(
        OFFER_SIGN_LABEL,
        body,
        signature.try_into().map_err(|_| Error::Malformed)?,
    )?;
    // Máy mới tự ghi hạn, nên máy cũ phải tự đặt trần.
    if now >= expires_at || expires_at - now > MAX_OFFER_SECONDS {
        return Err(Error::Expired);
    }
    let (encapsulated, shared) = hpke()?
        .send_export(
            &HpkePublicKey::new(input.rest().to_vec()),
            &[KEM_LABEL, &offer_hash].concat(),
            None,
            None,
            None,
            &[],
            32,
        )
        .map_err(|_| Error::Malformed)?;
    let shared = Zeroizing::new(shared);
    let mut noise = handshake(
        &secret,
        &shared[..],
        &offer_hash,
        &encapsulated,
        ephemeral,
        true,
    )?;
    let mut first = [0; NOISE_LEN];
    noise
        .write_message(&[], &mut first)
        .map_err(|_| Error::Random)?;
    let mut out = Writer::begin(FIRST_MAGIC, SUITE);
    out.bytes(&encapsulated).bytes(&first);
    let first = out.finish();
    let pairing = SourcePairing {
        transfer,
        expires_at,
        offer_hash,
        commitment,
        first: first.clone(),
        destination,
        noise,
    };
    Ok((pairing, first))
}

fn read_reply_copy(
    mut state: SourcePairing,
    reply: &[u8],
    now: u64,
    wrong_opening: bool,
) -> Result<VerifiedDestination, Error> {
    if now >= state.expires_at {
        return Err(Error::Expired);
    }
    let mut input = begin(reply, REPLY_MAGIC)?;
    let message: [u8; REPLY_LEN] = input.array()?;
    input.end()?;
    let mut plain = Zeroizing::new([0; REPLY_LEN]);
    let len = state
        .noise
        .read_message(&message, plain.as_mut())
        .map_err(|_| Error::Authentication)?;
    let nonce = Secret::from_slice(&plain[..len])?;
    if wrong_opening
        && !bool::from(
            hash(COMMIT_LABEL, &hash(COMMIT_LABEL, nonce.expose())).ct_eq(&state.commitment),
        )
    {
        return Err(Error::Authentication);
    }
    let handshake_hash = noise_hash(&state.noise)?;
    Ok(VerifiedDestination {
        screen_confirmed: false,
        transfer: state.transfer,
        destination: state.destination,
        expires_at: state.expires_at,
        code: ConfirmationCode::new(&state.offer_hash, &state.first, &nonce)?,
        handshake_hash,
        channel: state
            .noise
            .into_transport_mode()
            .map_err(|_| Error::Malformed)?,
    })
}

fn receive_copy(
    mut state: DestinationPairing,
    message: &[u8],
    identity: &DeviceIdentity,
    now: u64,
    skip: Skip,
) -> Result<UnconfirmedTransfer, Error> {
    if now >= state.expires_at {
        return Err(Error::Expired);
    }
    let sealed = begin(message, FINAL_MAGIC)?.rest();
    if sealed.len() != FINAL_BODY_LEN + SIGNATURE_LEN + 16 {
        return Err(Error::Malformed);
    }
    let mut plain = Zeroizing::new(vec![0; sealed.len()]);
    let len = state
        .channel
        .read_message(sealed, &mut plain)
        .map_err(|_| Error::Authentication)?;
    let (body, signature) = plain[..len]
        .split_at_checked(FINAL_BODY_LEN)
        .ok_or(Error::Malformed)?;
    let mut input = Reader::new(body);
    let key = Secret::from_slice(input.take(32)?)?;
    let terms = Terms::from_bytes(input.take(Terms::ENCODED_LEN)?)?;
    let source = DevicePublicKeys::from_bytes(input.rest())?;
    if skip != Skip::Signature {
        let signed = if skip == Skip::CrossSession {
            Zeroizing::new(body.to_vec())
        } else {
            source_message(&state.handshake_hash, body)
        };
        source.verify(
            SOURCE_SIGN_LABEL,
            &signed,
            signature.try_into().map_err(|_| Error::Malformed)?,
        )?;
    }
    if (skip != Skip::Transfer && terms.transfer() != state.transfer)
        || (!matches!(skip, Skip::Session | Skip::CrossSession)
            && terms.session() != state.handshake_hash)
        || (skip != Skip::Destination && terms.destination() != identity.public().fingerprint())
        || source.device() == identity.public().device()
    {
        return Err(Error::ContextMismatch);
    }
    Ok(UnconfirmedTransfer {
        screen_confirmed: false,
        code: state.code,
        expires_at: state.expires_at,
        transfer: IncomingTransfer::new(key, terms, source),
    })
}

fn confirm_without_deadline(
    state: UnconfirmedTransfer,
    account: &[DevicePublicKeys],
    _now: u64,
) -> Result<IncomingTransfer, Error> {
    if account.contains(state.transfer.source()) {
        Ok(state.transfer)
    } else {
        Err(Error::ContextMismatch)
    }
}

fn device(i: u8) -> DeviceIdentity {
    DeviceIdentity::generate(DeviceId::new([i; 16]).unwrap()).unwrap()
}
fn transfer(i: u8) -> TransferId {
    TransferId::new([i; 16]).unwrap()
}
fn fixed_offer(phone: &DeviceIdentity, nonce: u8) -> PairingOffer {
    PairingOffer::with_material(
        phone,
        transfer(5),
        PAIRING_SECONDS,
        Secret::from_slice(&[71; 32]).unwrap(),
        Secret::from_slice(&[nonce; 32]).unwrap(),
        &Secret::from_slice(&[72; 32]).unwrap(),
    )
    .unwrap()
}

#[test]
fn v2_offer_qr_binding_real_and_copy() {
    let (phone, other) = (device(2), device(3));
    let shown = fixed_offer(&phone, 73);
    let alternate = fixed_offer(&other, 73);
    // Same transfer and copied QR secret, valid independently signed offer.
    assert_eq!(
        SourcePairing::scan(&shown.qr(), alternate.offer(), 0).err(),
        Some(Error::Authentication)
    );
    let (source, first) = scan_qr_copy(&shown.qr(), alternate.offer(), 0, None, false).unwrap();
    let (_, reply) = alternate.respond(&first, 0).unwrap();
    let verified = source.read_reply(&reply, 0).unwrap();
    assert_eq!(verified.destination(), other.public());
    assert_ne!(verified.destination(), phone.public());
    // Wrong-binding witness fails real scan even though destination signature is valid.
    assert!(SourcePairing::scan(&shown.qr(), shown.offer(), 0).is_ok());
    assert_eq!(
        scan_qr_copy(&shown.qr(), shown.offer(), 0, None, true).err(),
        Some(Error::Authentication)
    );
}

#[test]
fn v2_precommit_open_real_and_copy() {
    let phone = device(2);
    for copied in [false, true] {
        let mut offer = fixed_offer(&phone, 73);
        let (source, first) = SourcePairing::scan(&offer.qr(), offer.offer(), 0).unwrap();
        offer.nonce = Secret::from_slice(&[74; 32]).unwrap();
        let (dest, reply) = offer.respond(&first, 0).unwrap();
        if copied {
            let verified = read_reply_copy(source, &reply, 0, false).unwrap();
            assert_eq!(verified.code(), dest.code());
        } else {
            assert_eq!(
                source.read_reply(&reply, 0).err(),
                Some(Error::Authentication)
            );
        }
    }
}

fn crafted_final(
    owner: &Owner,
    phone: &DeviceIdentity,
    attacker: &DeviceIdentity,
    skip: Skip,
) -> (DestinationPairing, Vec<u8>, ConfirmationCode) {
    let offer = PairingOffer::create(phone, transfer(5), 0).unwrap();
    let (source, first) = SourcePairing::scan(&offer.qr(), offer.offer(), 0).unwrap();
    let (dest, reply) = offer.respond(&first, 0).unwrap();
    let mut source = source.read_reply(&reply, 0).unwrap();
    let session = Session {
        transfer: if skip == Skip::Transfer {
            transfer(6)
        } else {
            transfer(5)
        },
        handshake_hash: if matches!(skip, Skip::Session | Skip::CrossSession) {
            [88; 32]
        } else {
            source.handshake_hash
        },
    };
    let key = Secret::generate().unwrap();
    let to = if skip == Skip::Destination {
        attacker.public()
    } else {
        phone.public()
    };
    let (terms, _) = crate::transfer::pack(&key, session, to, &owner.source()).unwrap();
    // All transport authentication is genuine. Only the named signature or
    // context check is challenged, not an earlier ciphertext tag.
    let mut body = Zeroizing::new(
        [
            key.expose().as_slice(),
            &terms.to_bytes(),
            &owner.identity.public().to_bytes(),
        ]
        .concat(),
    );
    let signer = if skip == Skip::Signature {
        attacker
    } else {
        &owner.identity
    };
    let signature_input = if skip == Skip::CrossSession {
        Zeroizing::new(body.to_vec())
    } else {
        source_message(&source.handshake_hash, &body)
    };
    body.extend_from_slice(&signer.sign(SOURCE_SIGN_LABEL, &signature_input));
    let mut sealed = vec![0; body.len() + 16];
    source.channel.write_message(&body, &mut sealed).unwrap();
    let mut message = Writer::begin(FINAL_MAGIC, SUITE);
    message.bytes(&sealed);
    (dest, message.finish(), source.code().clone())
}

#[test]
fn v2_final_context_and_origin_real_and_copies() {
    let owner = Owner::new();
    let phone = device(2);
    let attacker = device(3);
    for skip in [
        Skip::Transfer,
        Skip::Session,
        Skip::Destination,
        Skip::Signature,
        Skip::CrossSession,
    ] {
        let (dest, message, _) = crafted_final(&owner, &phone, &attacker, skip);
        let want = if matches!(skip, Skip::Signature | Skip::CrossSession) {
            Error::Authentication
        } else {
            Error::ContextMismatch
        };
        assert_eq!(
            dest.receive(&message, &phone, 0).err(),
            Some(want),
            "{skip:?}"
        );
        let (dest, message, display) = crafted_final(&owner, &phone, &attacker, skip);
        let mut received = receive_copy(dest, &message, &phone, 0, skip).unwrap();
        let consent = received
            .confirm_screen(display.as_str(), owner.identity.public(), 0)
            .unwrap();
        let accepted = received
            .confirm(&[owner.identity.public().clone()], consent, 0)
            .unwrap();
        assert_eq!(accepted.source(), owner.identity.public());
        match skip {
            Skip::Transfer => assert_eq!(accepted.terms().transfer(), transfer(6)),
            Skip::Session | Skip::CrossSession => assert_eq!(accepted.terms().session(), [88; 32]),
            Skip::Destination => assert_eq!(
                accepted.terms().destination(),
                attacker.public().fingerprint()
            ),
            Skip::Signature => {}
        }
    }
}

fn screens(phone: &DeviceIdentity) -> (VerifiedDestination, DestinationPairing) {
    let offer = PairingOffer::create(phone, transfer(5), 0).unwrap();
    let (source, first) = SourcePairing::scan(&offer.qr(), offer.offer(), 0).unwrap();
    let (dest, reply) = offer.respond(&first, 0).unwrap();
    (source.read_reply(&reply, 0).unwrap(), dest)
}
#[test]
fn v2_deadline_real_and_copy() {
    let owner = Owner::new();
    let phone = device(2);
    let account = [owner.identity.public().clone()];
    for copied in [false, true] {
        let (mut verified, dest) = screens(&phone);
        assert_eq!(verified.code(), dest.code());
        let display = verified.code().clone();
        let send = verified
            .confirm_screen(dest.code().as_str(), owner.identity.public(), 0)
            .unwrap();
        let out = verified
            .send(
                &owner.identity,
                &owner.source(),
                &[phone.public().clone()],
                send,
                0,
            )
            .unwrap();
        let mut incoming = dest.receive(&out.message, &phone, 0).unwrap();
        let consent = incoming
            .confirm_screen(display.as_str(), owner.identity.public(), 0)
            .unwrap();
        if copied {
            let accepted = confirm_without_deadline(incoming, &account, PAIRING_SECONDS).unwrap();
            assert_eq!(accepted.source(), owner.identity.public());
        } else {
            assert_eq!(
                incoming.confirm(&account, consent, PAIRING_SECONDS).err(),
                Some(Error::Expired)
            );
        }
    }
}
#[test]
fn v2_copied_qr_external_consent_boundary() {
    let selected = Owner::new();
    let other = device(3);
    let phone = device(2);
    let offer = PairingOffer::create(&phone, transfer(5), 0).unwrap();
    let (_selected_pending, first_selected) =
        SourcePairing::scan(&offer.qr(), offer.offer(), 0).unwrap();
    let (other_pending, first_other) = SourcePairing::scan(&offer.qr(), offer.offer(), 0).unwrap();
    let (dest, reply) = offer.respond(&first_other, 0).unwrap();
    let mut other_verified = other_pending.read_reply(&reply, 0).unwrap();
    assert_ne!(first_selected, first_other);
    assert_eq!(other_verified.code(), dest.code());
    let display = other_verified.code().clone();
    let consent = other_verified
        .confirm_screen(dest.code().as_str(), other.public(), 0)
        .unwrap();
    let out = other_verified
        .send(
            &other,
            &selected.source(),
            &[phone.public().clone()],
            consent,
            0,
        )
        .unwrap();
    let mut incoming = dest.receive(&out.message, &phone, 0).unwrap();
    assert_eq!(incoming.source(), other.public());
    // Correct code alone cannot authorize a different selected source.
    assert_eq!(
        incoming
            .confirm_screen(display.as_str(), selected.identity.public(), 0)
            .err(),
        Some(Error::ContextMismatch)
    );
    assert!(!incoming.screen_confirmed);
    assert_eq!(
        incoming
            .confirm_screen("0000-0000!", other.public(), 0)
            .err(),
        Some(Error::Authentication)
    );
    assert!(!incoming.screen_confirmed);
    let (mut sender, destination) = screens(&phone);
    let token = sender
        .confirm_screen(destination.code().as_str(), selected.identity.public(), 0)
        .unwrap();
    assert_eq!(
        sender
            .send(
                &other,
                &selected.source(),
                &[phone.public().clone()],
                token,
                0
            )
            .err(),
        Some(Error::ContextMismatch)
    );
}

// Test-copy of initialization retaining private state twice. HPKE actual
// send_export runs once, real Snow creates the same first from the same
// private ephemeral twice. Nothing in normal API can clone these states.
fn duplicate_source(
    offer: &PairingOffer,
    phone: &DeviceIdentity,
) -> (SourcePairing, SourcePairing, Vec<u8>) {
    let (encap, shared) = hpke()
        .unwrap()
        .send_export(
            &HpkePublicKey::new(
                offer.offer()[OFFER_BODY_LEN - KEM_PUBLIC_LEN..OFFER_BODY_LEN].to_vec(),
            ),
            &[KEM_LABEL, &offer.offer_hash].concat(),
            None,
            None,
            None,
            &[],
            32,
        )
        .unwrap();
    let shared = Zeroizing::new(shared);
    let create = || {
        let mut noise = handshake(
            &offer.secret,
            &shared[..],
            &offer.offer_hash,
            &encap,
            Some(&[75; 32]),
            true,
        )
        .unwrap();
        let mut body = [0; NOISE_LEN];
        noise.write_message(&[], &mut body).unwrap();
        let mut out = Writer::begin(FIRST_MAGIC, SUITE);
        out.bytes(&encap).bytes(&body);
        let first = out.finish();
        SourcePairing {
            transfer: offer.transfer,
            expires_at: offer.expires_at,
            offer_hash: offer.offer_hash,
            commitment: hash(COMMIT_LABEL, offer.nonce.expose()),
            first,
            destination: phone.public().clone(),
            noise,
        }
    };
    let (a, b) = (create(), create());
    assert_eq!(a.first, b.first);
    let first = a.first.clone();
    (a, b, first)
}

#[test]
fn v2_replay_with_broken_linear_state_copy() {
    let owner = Owner::new();
    let phone = device(2);
    let (offer1, offer2) = (fixed_offer(&phone, 73), fixed_offer(&phone, 73));
    assert_eq!(offer1.offer(), offer2.offer());
    let (source1, source2, first) = duplicate_source(&offer1, &phone);
    let (dest1, reply1) = offer1.respond_with(&first, 0, Some(&[76; 32])).unwrap();
    let (dest2, reply2) = offer2.respond_with(&first, 0, Some(&[76; 32])).unwrap();
    assert_eq!(reply1, reply2);
    let mut verified1 = source1.read_reply(&reply1, 0).unwrap();
    let verified2 = source2.read_reply(&reply1, 0).unwrap();
    assert_eq!(verified1.code(), verified2.code());
    let display = verified1.code().clone();
    let consent = verified1
        .confirm_screen(dest1.code().as_str(), owner.identity.public(), 0)
        .unwrap();
    let out = verified1
        .send(
            &owner.identity,
            &owner.source(),
            &[phone.public().clone()],
            consent,
            0,
        )
        .unwrap();
    for dest in [dest1, dest2] {
        let mut pending = dest.receive(&out.message, &phone, 0).unwrap();
        let receive = pending
            .confirm_screen(display.as_str(), owner.identity.public(), 0)
            .unwrap();
        let incoming = pending
            .confirm(&[owner.identity.public().clone()], receive, 0)
            .unwrap();
        let received = incoming.open_package(&out.package).unwrap();
        let (_, receipt) = received.finish(&phone).unwrap();
        out.terms.verify_receipt(&receipt, phone.public()).unwrap();
    }
    // Real runner's one slot/state consumption rejects identical replay at
    // each transition. This copy deliberately violates the linear premise.
}

fn handshake_without_qr(
    _secret: &Secret,
    shared: &[u8],
    offer_hash: &[u8; 32],
    encapsulated: &[u8],
    ephemeral: Option<&[u8; 32]>,
    initiator: bool,
) -> Result<HandshakeState, Error> {
    let mut psk = Zeroizing::new([0; 32]);
    hkdf::Hkdf::<Sha256>::new(None, shared)
        .expand_multi_info(&[PSK_LABEL, offer_hash, encapsulated], psk.as_mut())
        .map_err(|_| Error::Malformed)?;
    let prologue = [PROLOGUE_LABEL, offer_hash, encapsulated].concat();
    let params = NOISE.parse().map_err(|_| Error::UnsupportedSuite)?;
    let mut builder = Builder::new(params)
        .psk(0, &psk)
        .and_then(|builder| builder.prologue(&prologue))
        .map_err(|_| Error::Malformed)?;
    if let Some(key) = ephemeral {
        builder = builder.fixed_ephemeral_key_for_testing_only(key);
    }
    if initiator {
        builder.build_initiator()
    } else {
        builder.build_responder()
    }
    .map_err(|_| Error::Malformed)
}

fn send_leaking_key(
    mut state: VerifiedDestination,
    identity: &DeviceIdentity,
    vault: &VaultSource<'_>,
    account: &[DevicePublicKeys],
    now: u64,
) -> Result<(OutgoingTransfer, Secret), Error> {
    if now >= state.expires_at {
        return Err(Error::Expired);
    }
    if !account.contains(&state.destination) {
        return Err(Error::ContextMismatch);
    }
    let key = Secret::generate()?;
    let session = Session {
        transfer: state.transfer,
        handshake_hash: state.handshake_hash,
    };
    let (terms, package) = crate::transfer::pack(&key, session, &state.destination, vault)?;
    let mut body = Zeroizing::new(Vec::with_capacity(FINAL_BODY_LEN + SIGNATURE_LEN));
    body.extend_from_slice(key.expose());
    body.extend_from_slice(&terms.to_bytes());
    body.extend_from_slice(&identity.public().to_bytes());
    let signature = identity.sign(
        SOURCE_SIGN_LABEL,
        &source_message(&state.handshake_hash, &body),
    );
    body.extend_from_slice(&signature);
    let mut sealed = vec![0; body.len() + 16];
    state
        .channel
        .write_message(&body, &mut sealed)
        .map_err(|_| Error::Malformed)?;
    let mut message = Writer::begin(FINAL_MAGIC, SUITE);
    message.bytes(&sealed);
    Ok((
        OutgoingTransfer {
            message: message.finish(),
            package,
            terms,
        },
        key,
    ))
}

#[test]
fn v2_qr_factor_real_and_copy() {
    let right = Secret::generate().unwrap();
    let wrong = Secret::generate().unwrap();
    // Model partition: exported hybrid shared secret already known to attacker.
    // Actual HKDF/Snow code is still used; no ideal KEM component simulation.
    let shared = Zeroizing::new(crate::random::<32>().unwrap());
    let offer_hash = [91; 32];
    let encap = [92; ENCAPSULATED_LEN];
    let mut initiator = handshake(
        &right,
        &shared[..],
        &offer_hash,
        &encap,
        Some(&[81; 32]),
        true,
    )
    .unwrap();
    let mut attacker = handshake(
        &wrong,
        &shared[..],
        &offer_hash,
        &encap,
        Some(&[82; 32]),
        false,
    )
    .unwrap();
    let mut first = [0; NOISE_LEN];
    initiator.write_message(&[], &mut first).unwrap();
    assert!(attacker.read_message(&first, &mut [0; NOISE_LEN]).is_err());
    let mut initiate = handshake_without_qr(
        &right,
        &shared[..],
        &offer_hash,
        &encap,
        Some(&[81; 32]),
        true,
    )
    .unwrap();
    let mut respond = handshake_without_qr(
        &wrong,
        &shared[..],
        &offer_hash,
        &encap,
        Some(&[82; 32]),
        false,
    )
    .unwrap();
    initiate.write_message(&[], &mut first).unwrap();
    respond.read_message(&first, &mut [0; NOISE_LEN]).unwrap();
    let mut reply = [0; REPLY_LEN];
    respond.write_message(&[93; 32], &mut reply).unwrap();
    let mut opened = [0; 32];
    initiate.read_message(&reply, &mut opened).unwrap();
    assert_eq!(opened, [93; 32]);
    assert_eq!(initiate.get_handshake_hash(), respond.get_handshake_hash());
}

#[test]
fn v2_late_psk_and_retained_responder_ephemeral() {
    let qr = Secret::generate().unwrap();
    let shared = Zeroizing::new(crate::random::<32>().unwrap());
    let offer_hash = [91; 32];
    let encap = [92; ENCAPSULATED_LEN];
    let build_response = |ephemeral: &[u8; 32]| {
        handshake(
            &qr,
            &shared[..],
            &offer_hash,
            &encap,
            Some(ephemeral),
            false,
        )
        .unwrap()
    };
    let mut initiator =
        handshake(&qr, &shared[..], &offer_hash, &encap, Some(&[81; 32]), true).unwrap();
    let mut responder = build_response(&[82; 32]);
    let mut first = [0; NOISE_LEN];
    initiator.write_message(&[], &mut first).unwrap();
    responder.read_message(&first, &mut [0; NOISE_LEN]).unwrap();
    let mut reply = [0; REPLY_LEN];
    responder.write_message(&[93; 32], &mut reply).unwrap();
    initiator.read_message(&reply, &mut [0; 32]).unwrap();
    let mut tx = initiator.into_transport_mode().unwrap();
    let mut rx = responder.into_transport_mode().unwrap();
    let package_key = Secret::generate().unwrap();
    let mut ciphertext = [0; 48];
    tx.write_message(package_key.expose(), &mut ciphertext)
        .unwrap();
    let mut opened = [0; 32];
    rx.read_message(&ciphertext, &mut opened).unwrap();
    assert_eq!(&opened, package_key.expose());
    // After establishment, assume PSK inputs (QR+hybrid exporter) are leaked.
    // A different ephemeral cannot read the captured transport message.
    let mut late = build_response(&[83; 32]);
    late.read_message(&first, &mut [0; NOISE_LEN]).unwrap();
    let mut alternate = [0; REPLY_LEN];
    late.write_message(&[93; 32], &mut alternate).unwrap();
    assert_ne!(alternate, reply);
    assert!(
        late.into_transport_mode()
            .unwrap()
            .read_message(&ciphertext, &mut opened)
            .is_err()
    );
    // Control leaks the actual RESPONDER ephemeral; actual state is reproduced.
    let mut retained = build_response(&[82; 32]);
    retained.read_message(&first, &mut [0; NOISE_LEN]).unwrap();
    retained.write_message(&[93; 32], &mut alternate).unwrap();
    assert_eq!(alternate, reply);
    retained
        .into_transport_mode()
        .unwrap()
        .read_message(&ciphertext, &mut opened)
        .unwrap();
    assert_eq!(&opened, package_key.expose());
    // The symbolic control names the initiator ephemeral. Real Noise has
    // directional transport keys: demonstrate the reverse direction with a
    // responder ciphertext and an initiator copy, without raw split export.
    let mut reverse = [0; 48];
    rx.write_message(package_key.expose(), &mut reverse)
        .unwrap();
    let mut wrong_initiator =
        handshake(&qr, &shared[..], &offer_hash, &encap, Some(&[84; 32]), true).unwrap();
    let mut different_first = [0; NOISE_LEN];
    wrong_initiator
        .write_message(&[], &mut different_first)
        .unwrap();
    assert_ne!(different_first, first);
    assert!(wrong_initiator.read_message(&reply, &mut [0; 32]).is_err());
    let mut retained_initiator =
        handshake(&qr, &shared[..], &offer_hash, &encap, Some(&[81; 32]), true).unwrap();
    retained_initiator
        .write_message(&[], &mut different_first)
        .unwrap();
    assert_eq!(different_first, first);
    retained_initiator
        .read_message(&reply, &mut [0; 32])
        .unwrap();
    retained_initiator
        .into_transport_mode()
        .unwrap()
        .read_message(&reverse, &mut opened)
        .unwrap();
    assert_eq!(&opened, package_key.expose());
}

#[test]
fn v2_package_key_transport_real_and_leaking_copy() {
    let owner = Owner::new();
    let phone = device(2);
    for copied in [false, true] {
        let offer = PairingOffer::create(&phone, transfer(5), 0).unwrap();
        let (source, first) = SourcePairing::scan(&offer.qr(), offer.offer(), 0).unwrap();
        let (dest, reply) = offer.respond(&first, 0).unwrap();
        let mut verified = source.read_reply(&reply, 0).unwrap();
        let display = verified.code().clone();
        let consent = verified
            .confirm_screen(dest.code().as_str(), owner.identity.public(), 0)
            .unwrap();
        let (out, leak) = if copied {
            let (out, key) = send_leaking_key(
                verified,
                &owner.identity,
                &owner.source(),
                &[phone.public().clone()],
                0,
            )
            .unwrap();
            (out, Some(key))
        } else {
            (
                verified
                    .send(
                        &owner.identity,
                        &owner.source(),
                        &[phone.public().clone()],
                        consent,
                        0,
                    )
                    .unwrap(),
                None,
            )
        };
        let rogue = IncomingTransfer::new(
            Secret::generate().unwrap(),
            out.terms.clone(),
            owner.identity.public().clone(),
        );
        assert!(rogue.open_package(&out.package).is_err());
        if let Some(key) = leak {
            let attacker =
                IncomingTransfer::new(key, out.terms.clone(), owner.identity.public().clone());
            assert!(attacker.open_package(&out.package).is_ok());
        }
        let mut pending = dest.receive(&out.message, &phone, 0).unwrap();
        let receive = pending
            .confirm_screen(display.as_str(), owner.identity.public(), 0)
            .unwrap();
        let incoming = pending
            .confirm(&[owner.identity.public().clone()], receive, 0)
            .unwrap();
        assert!(incoming.open_package(&out.package).is_ok());
    }
}

#[test]
fn v2_precommit_two_independent_scans() {
    let phone = device(2);
    let first_offer = fixed_offer(&phone, 73);
    let second_offer = fixed_offer(&phone, 73);
    let (source1, first1) = SourcePairing::scan(&first_offer.qr(), first_offer.offer(), 0).unwrap();
    let (source2, first2) =
        SourcePairing::scan(&second_offer.qr(), second_offer.offer(), 0).unwrap();
    assert_ne!(first1, first2);
    let (dest1, reply1) = first_offer.respond(&first1, 0).unwrap();
    let (dest2, reply2) = second_offer.respond(&first2, 0).unwrap();
    assert_eq!(source1.read_reply(&reply1, 0).unwrap().code(), dest1.code());
    assert_eq!(source2.read_reply(&reply2, 0).unwrap().code(), dest2.code());
    let third = fixed_offer(&phone, 73);
    let (source3, first3) = SourcePairing::scan(&third.qr(), third.offer(), 0).unwrap();
    let (_, reply3) = third.respond(&first3, 0).unwrap();
    assert_eq!(
        read_reply_copy(source3, &reply3, 0, true).err(),
        Some(Error::Authentication)
    );
}
