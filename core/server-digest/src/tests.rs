use super::*;
use serde_json::Value;

const RFC4231: &str = include_str!("../../test-vectors/rfc4231-hmac-sha256.json");
const OWN: &str = include_str!("../../test-vectors/server-digest-v1.json");

fn cases(file: &str) -> Vec<Value> {
    let file: Value = serde_json::from_str(file).unwrap();
    file["cases"].as_array().unwrap().clone()
}

fn hex(value: &Value) -> Vec<u8> {
    let text = value.as_str().unwrap();
    assert!(text.len().is_multiple_of(2));
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

fn version(number: i32) -> KeyVersion {
    KeyVersion::new(number).unwrap()
}

fn key(purpose: DigestPurpose, first_byte: u8) -> DigestKey {
    let mut material = [7; KEY_BYTES];
    material[0] = first_byte;
    DigestKey::new(purpose, version(1), &material).unwrap()
}

#[test]
fn rfc_4231_vectors() {
    let cases = cases(RFC4231);
    assert_eq!(cases.len(), 7);
    for case in cases {
        let expected = hex(&case["mac"]);
        let mut mac = hmac_sha256(&hex(&case["mac_input_key"]));
        mac.update(&hex(&case["data"]));
        let actual = mac.finalize().into_bytes();
        // Ca 5 công bố thẻ cắt còn 128 bit.
        assert_eq!(expected.len(), if case["case"] == 5 { 16 } else { 32 });
        assert_eq!(actual[..expected.len()], expected, "case {}", case["case"]);
    }
}

#[test]
fn own_vectors_pin_the_message_encoding() {
    let cases = cases(OWN);
    let mut macs = std::collections::HashSet::new();
    for purpose in DigestPurpose::ALL {
        let label = purpose.label().strip_suffix(b"\0").unwrap();
        assert!(
            cases
                .iter()
                .any(|case| case["purpose"].as_str().unwrap().as_bytes() == label),
            "{purpose:?} has no vector"
        );
        for case in &cases {
            if case["purpose"].as_str().unwrap().as_bytes() != label {
                continue;
            }
            let key = DigestKey::new(purpose, version(1), &hex(&case["mac_input_key"])).unwrap();
            let fields: Vec<_> = case["fields"].as_array().unwrap().iter().map(hex).collect();
            let fields: Vec<_> = fields.iter().map(Vec::as_slice).collect();
            let expected = hex(&case["mac"]);
            assert_eq!(
                key.digest(&fields).as_bytes().as_slice(),
                expected,
                "{case}"
            );
            let stored = DigestTag::from_stored(version(1), &expected).unwrap();
            assert!(key.verify(&fields, &stored));
            macs.insert(expected);
        }
    }
    // Khác mục đích, khác khóa hoặc khác ranh giới trường đều cho thẻ khác.
    assert_eq!(macs.len(), cases.len());
}

#[test]
fn verification_rejects_every_kind_of_mismatch() {
    let secret = key(DigestPurpose::SessionToken, 1);
    let tag = secret.digest(&[b"token"]);
    assert!(secret.verify(&[b"token"], &tag));
    assert!(!secret.verify(&[b"tokem"], &tag));
    assert!(!secret.verify(&[b"token", b""], &tag));
    assert!(!secret.verify(&[], &tag));
    assert!(!key(DigestPurpose::SessionToken, 2).verify(&[b"token"], &tag));
    assert!(!key(DigestPurpose::LoginRequest, 1).verify(&[b"token"], &tag));

    for bit in 0..TAG_BYTES * 8 {
        let mut bytes = *tag.as_bytes();
        bytes[bit / 8] ^= 1 << (bit % 8);
        let flipped = DigestTag::from_stored(version(1), &bytes).unwrap();
        assert!(!secret.verify(&[b"token"], &flipped), "bit {bit}");
    }
    let other_version = DigestTag::from_stored(version(2), tag.as_bytes()).unwrap();
    assert!(!secret.verify(&[b"token"], &other_version));
    for length in [0, 16, 31, 33] {
        assert!(DigestTag::from_stored(version(1), &vec![0; length]).is_none());
    }
}

#[test]
fn keys_have_one_length_and_a_positive_version() {
    for length in [0, 1, 16, 31, 33, 64] {
        assert_eq!(
            DigestKey::new(DigestPurpose::OtpCode, version(1), &vec![1; length]).unwrap_err(),
            KeyError::WrongLength
        );
    }
    assert!(KeyVersion::new(0).is_none());
    assert!(KeyVersion::new(-1).is_none());
    assert_eq!(KeyVersion::new(i32::MAX).unwrap().get(), i32::MAX);
}

#[test]
fn duplicate_material_is_detected_across_purposes() {
    let first = key(DigestPurpose::EmailLookup, 1);
    assert!(first.has_same_material(&key(DigestPurpose::OtpCode, 1)));
    assert!(!first.has_same_material(&key(DigestPurpose::OtpCode, 2)));
}

#[test]
fn secrets_are_redacted_and_wiped() {
    fn wiped_on_drop<T: zeroize::ZeroizeOnDrop>(_: &T) {}
    let material: [u8; KEY_BYTES] = std::array::from_fn(|i| 201 + u8::try_from(i).unwrap());
    let key = DigestKey::new(DigestPurpose::OtpCode, version(3), &material).unwrap();
    wiped_on_drop(&key.material);
    assert_eq!(
        format!("{key:?}"),
        "DigestKey { purpose: OtpCode, version: KeyVersion(3), .. }"
    );
    assert_eq!(
        format!("{:?}", key.digest(&[b"012345"])),
        "DigestTag { version: KeyVersion(3), .. }"
    );
}

#[test]
fn random_values_are_filled_and_distinct() {
    let first = random_256().unwrap();
    let second = random_256().unwrap();
    assert_ne!(*first, [0; 32]);
    assert_ne!(*first, *second);
}
