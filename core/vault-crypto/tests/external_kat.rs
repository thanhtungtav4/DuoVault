//! Vector công bố của từng thuật toán, chạy thẳng trên thư viện mà lõi dùng. Bộ
//! `vault-crypto-v1` do cùng một tác giả viết ở cả hai phía; tệp này neo các phép
//! gốc vào nguồn ngoài dự án. X-Wing được neo trong bộ sinh vector Python.

#![allow(clippy::unwrap_used)]

use aes_gcm::Aes256Gcm;
use aes_gcm::aead::{Aead, KeyInit, Payload};
use argon2::{Algorithm, Argon2, AssociatedData, ParamsBuilder, Version};
use chacha20poly1305::XChaCha20Poly1305;
use ed25519_dalek::{Signature, Signer, SigningKey};
use hkdf::Hkdf;
use serde_json::Value;
use sha2::Sha256;

fn vector(name: &str) -> Value {
    let all: Value =
        serde_json::from_str(include_str!("../../test-vectors/external-primitives.json")).unwrap();
    all[name].clone()
}

fn hex(value: &Value) -> Vec<u8> {
    let text = value.as_str().unwrap();
    assert_eq!(text.len() % 2, 0);
    (0..text.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&text[at..at + 2], 16).unwrap())
        .collect()
}

fn check_aead<A: Aead + KeyInit>(name: &str) {
    let v = vector(name);
    let cipher = A::new_from_slice(&hex(&v["key"])).unwrap();
    let nonce = hex(&v["nonce"]);
    let nonce = nonce.as_slice().try_into().unwrap();
    let (aad, plaintext, sealed) = (hex(&v["aad"]), hex(&v["plaintext"]), hex(&v["sealed"]));
    let payload = |msg| Payload { msg, aad: &aad };
    assert_eq!(cipher.encrypt(nonce, payload(&plaintext)).unwrap(), sealed);
    assert_eq!(cipher.decrypt(nonce, payload(&sealed)).unwrap(), plaintext);
    let mut bad = sealed.clone();
    *bad.last_mut().unwrap() ^= 1;
    assert!(cipher.decrypt(nonce, payload(&bad)).is_err());
}

#[test]
fn aeads_match_published_vectors() {
    check_aead::<Aes256Gcm>("aes_256_gcm");
    check_aead::<XChaCha20Poly1305>("xchacha20_poly1305");
}

#[test]
fn hkdf_matches_rfc5869() {
    let v = vector("hkdf_sha256");
    let mut okm = [0; 42];
    Hkdf::<Sha256>::new(Some(&hex(&v["salt"])), &hex(&v["ikm"]))
        .expand(&hex(&v["info"]), &mut okm)
        .unwrap();
    assert_eq!(okm.as_slice(), hex(&v["okm"]));
}

#[test]
fn argon2id_matches_rfc9106() {
    let v = vector("argon2id");
    let number = |name: &str| u32::try_from(v[name].as_u64().unwrap()).unwrap();
    let params = ParamsBuilder::new()
        .m_cost(number("memory_kib"))
        .t_cost(number("passes"))
        .p_cost(number("lanes"))
        .data(AssociatedData::new(&hex(&v["aad"])).unwrap())
        .output_len(32)
        .build()
        .unwrap();
    let secret = hex(&v["secret"]);
    let mut tag = [0; 32];
    Argon2::new_with_secret(&secret, Algorithm::Argon2id, Version::V0x13, params)
        .unwrap()
        .hash_password_into(&hex(&v["password"]), &hex(&v["salt"]), &mut tag)
        .unwrap();
    assert_eq!(tag.as_slice(), hex(&v["tag"]));
}

#[test]
fn ed25519_matches_rfc8032() {
    let v = vector("ed25519");
    let key = SigningKey::from_bytes(&hex(&v["seed"]).try_into().unwrap());
    let message = hex(&v["message"]);
    assert_eq!(key.verifying_key().as_bytes().as_slice(), hex(&v["public"]));
    let signature = key.sign(&message);
    assert_eq!(signature.to_bytes().as_slice(), hex(&v["signature"]));
    let mut bad = signature.to_bytes();
    bad[0] ^= 1;
    assert!(
        key.verifying_key()
            .verify_strict(&message, &Signature::from_bytes(&bad))
            .is_err()
    );
}
