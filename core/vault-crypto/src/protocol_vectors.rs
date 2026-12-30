//! Published interoperability vector (Noise) and independently computed
//! cross-comparisons (HPKE and STREAM). The mobile runner uses these same
//! fixtures; see core/test-vectors/README.md for the provenance and boundaries.

#![allow(clippy::unwrap_used)]

use aead_stream::{NewStream, StreamBE32, StreamPrimitive};
use aes_gcm::{Aes256Gcm, aead::Payload};
use chacha20poly1305::XChaCha20Poly1305;
use serde_json::Value;
use snow::{Builder, HandshakeState, TransportState};

fn hex(value: &Value) -> Vec<u8> {
    let text = value.as_str().unwrap();
    assert_eq!(text.len() % 2, 0);
    (0..text.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&text[at..at + 2], 16).unwrap())
        .collect()
}

fn array<const N: usize>(value: &Value) -> [u8; N] {
    hex(value).try_into().unwrap()
}

fn noise() -> Value {
    serde_json::from_str(include_str!("../../test-vectors/external-noise.json")).unwrap()
}

fn comparisons() -> Value {
    serde_json::from_str(include_str!(
        "../../test-vectors/protocol-cross-comparison.json"
    ))
    .unwrap()
}

fn handshake(vector: &Value, initiator: bool, psk: &[u8; 32], prologue: &[u8]) -> HandshakeState {
    let name = vector["protocol_name"].as_str().unwrap();
    assert_eq!(name, "Noise_NNpsk0_25519_ChaChaPoly_SHA256");
    let ephemeral = hex(if initiator {
        &vector["init_ephemeral"]
    } else {
        &vector["resp_ephemeral"]
    });
    let builder = Builder::new(name.parse().unwrap())
        .psk(0, psk)
        .unwrap()
        .prologue(prologue)
        .unwrap()
        .fixed_ephemeral_key_for_testing_only(&ephemeral);
    if initiator {
        builder.build_initiator().unwrap()
    } else {
        builder.build_responder().unwrap()
    }
}

fn noise_handshakes(v: &Value) -> (HandshakeState, HandshakeState) {
    assert_eq!(v["init_psks"].as_array().unwrap().len(), 1);
    assert_eq!(v["resp_psks"].as_array().unwrap().len(), 1);
    (
        handshake(
            v,
            true,
            &array(&v["init_psks"][0]),
            &hex(&v["init_prologue"]),
        ),
        handshake(
            v,
            false,
            &array(&v["resp_psks"][0]),
            &hex(&v["resp_prologue"]),
        ),
    )
}

fn noise_handshake_exchange(
    sender: &mut HandshakeState,
    receiver: &mut HandshakeState,
    message: &Value,
) {
    let plaintext = hex(&message["payload"]);
    let ciphertext = hex(&message["ciphertext"]);
    let mut buffer = [0u8; 1024];
    let n = sender.write_message(&plaintext, &mut buffer).unwrap();
    assert_eq!(&buffer[..n], ciphertext);
    let n = receiver.read_message(&ciphertext, &mut buffer).unwrap();
    assert_eq!(&buffer[..n], plaintext);
}

fn noise_transport(v: &Value) -> (TransportState, TransportState) {
    let (mut i, mut r) = noise_handshakes(v);
    noise_handshake_exchange(&mut i, &mut r, &v["messages"][0]);
    noise_handshake_exchange(&mut r, &mut i, &v["messages"][1]);
    let expected = hex(&v["handshake_hash"]);
    assert_eq!(i.get_handshake_hash(), expected);
    assert_eq!(r.get_handshake_hash(), expected);
    (
        i.into_transport_mode().unwrap(),
        r.into_transport_mode().unwrap(),
    )
}

#[test]
fn noise_matches_published_cacophony_vector() {
    let v = noise();
    let messages = v["messages"].as_array().unwrap();
    assert_eq!(messages.len(), 6);
    let (mut i, mut r) = noise_transport(&v);
    let mut buffer = [0u8; 1024];
    for (index, message) in messages.iter().enumerate().skip(2) {
        let (sender, receiver) = if index % 2 == 0 {
            (&mut i, &mut r)
        } else {
            (&mut r, &mut i)
        };
        let payload = hex(&message["payload"]);
        let ciphertext = hex(&message["ciphertext"]);
        let n = sender.write_message(&payload, &mut buffer).unwrap();
        assert_eq!(&buffer[..n], ciphertext);
        let n = receiver.read_message(&ciphertext, &mut buffer).unwrap();
        assert_eq!(&buffer[..n], payload);
    }
}

#[test]
fn noise_rejects_modified_vector() {
    let v = noise();
    let first = hex(&v["messages"][0]["ciphertext"]);
    let mut bad = first.clone();
    *bad.last_mut().unwrap() ^= 1;
    let mut buffer = [0u8; 1024];

    // Fresh receiver for every invalid transcript.
    let (_, mut r) = noise_handshakes(&v);
    assert!(r.read_message(&bad, &mut buffer).is_err());
    let mut wrong_psk: [u8; 32] = array(&v["resp_psks"][0]);
    wrong_psk[0] ^= 1;
    let prologue = hex(&v["resp_prologue"]);
    let mut r = handshake(&v, false, &wrong_psk, &prologue);
    assert!(r.read_message(&first, &mut buffer).is_err());
    let mut wrong_prologue = prologue;
    wrong_prologue[0] ^= 1;
    let mut r = handshake(&v, false, &array(&v["resp_psks"][0]), &wrong_prologue);
    assert!(r.read_message(&first, &mut buffer).is_err());

    let (_, mut r) = noise_transport(&v);
    let mut transport_bad = hex(&v["messages"][2]["ciphertext"]);
    *transport_bad.last_mut().unwrap() ^= 1;
    assert!(r.read_message(&transport_bad, &mut buffer).is_err());

    // The second initiator transport message uses another nonce.
    let (_, mut r) = noise_transport(&v);
    assert!(
        r.read_message(&hex(&v["messages"][4]["ciphertext"]), &mut buffer)
            .is_err()
    );
}

#[test]
fn hpke_matches_independent_python_and_rejects_changes() {
    let all = comparisons();
    let v = &all["hpke"];
    assert_eq!(v["suite"], "XWingDraft06/HKDF-SHA256/ChaCha20Poly1305/Base");
    // Use the actual constructor from the grant/pairing implementation.
    let hpke = crate::grant::hpke().unwrap();
    let pair = hpke.derive_key_pair(&hex(&v["ikm"])).unwrap();
    assert_eq!(pair.public_key().as_slice(), hex(&v["public"]));
    let enc = hex(&v["enc"]);
    let info = hex(&v["info"]);
    let sealed = hex(&v["sealed"]);
    let plaintext = hex(&v["plaintext"]);
    let mut receiver = hpke
        .setup_receiver(&enc, pair.private_key(), &info, None, None, None)
        .unwrap();
    assert_eq!(receiver.export(&[], 32).unwrap(), hex(&v["exported"]));
    assert_eq!(receiver.open(&[], &sealed).unwrap(), plaintext);

    let open = |enc: &[u8], info: &[u8], aad: &[u8], sealed: &[u8]| {
        hpke.open(enc, pair.private_key(), info, aad, sealed, None, None, None)
    };
    let mut wrong_info = info.clone();
    wrong_info[0] ^= 1;
    assert!(open(&enc, &wrong_info, &[], &sealed).is_err());
    assert!(open(&enc, &info, b"changed AAD", &sealed).is_err());
    let mut wrong_enc = enc.clone();
    wrong_enc[0] ^= 1;
    assert!(open(&wrong_enc, &info, &[], &sealed).is_err());
    assert!(open(&enc[..enc.len() - 1], &info, &[], &sealed).is_err());
    let mut wrong_sealed = sealed.clone();
    *wrong_sealed.last_mut().unwrap() ^= 1;
    assert!(open(&enc, &info, &[], &wrong_sealed).is_err());
}

#[test]
fn stream_be32_matches_independent_python_and_rejects_changes() {
    let all = comparisons();
    let vectors = all["stream_be32"].as_array().unwrap();
    assert_eq!(vectors.len(), 2);
    // Use the same two concrete StreamBE32 instantiations as file.rs.
    macro_rules! check {
        ($aead:ty, $v:expr) => {{
            let v = $v;
            let key = hex(&v["key"]);
            let prefix = hex(&v["prefix"]);
            let stream = StreamBE32::<$aead>::new(
                key.as_slice().try_into().unwrap(),
                prefix.as_slice().try_into().unwrap(),
            );
            let records = v["records"].as_array().unwrap();
            assert_eq!(records.len(), 3);
            for record in records {
                let counter = u32::try_from(record["counter"].as_u64().unwrap()).unwrap();
                let final_block = record["final"].as_bool().unwrap();
                let aad = hex(&record["aad"]);
                let plaintext = hex(&record["plaintext"]);
                let sealed = hex(&record["sealed"]);
                assert_eq!(
                    stream
                        .encrypt(
                            counter,
                            final_block,
                            Payload {
                                msg: &plaintext,
                                aad: &aad
                            }
                        )
                        .unwrap(),
                    sealed
                );
                let payload = || Payload {
                    msg: &sealed,
                    aad: &aad,
                };
                assert_eq!(
                    stream.decrypt(counter, final_block, payload()).unwrap(),
                    plaintext
                );
                assert!(stream.decrypt(counter ^ 1, final_block, payload()).is_err());
                assert!(stream.decrypt(counter, !final_block, payload()).is_err());
                let mut wrong_aad = aad.clone();
                wrong_aad[0] ^= 1;
                assert!(
                    stream
                        .decrypt(
                            counter,
                            final_block,
                            Payload {
                                msg: &sealed,
                                aad: &wrong_aad
                            }
                        )
                        .is_err()
                );
                let mut wrong_sealed = sealed;
                *wrong_sealed.last_mut().unwrap() ^= 1;
                assert!(
                    stream
                        .decrypt(
                            counter,
                            final_block,
                            Payload {
                                msg: &wrong_sealed,
                                aad: &aad
                            }
                        )
                        .is_err()
                );
            }
        }};
    }
    assert_eq!(vectors[0]["suite"], "AES-256-GCM");
    check!(Aes256Gcm, &vectors[0]);
    assert_eq!(vectors[1]["suite"], "XChaCha20-Poly1305");
    check!(XChaCha20Poly1305, &vectors[1]);
}
