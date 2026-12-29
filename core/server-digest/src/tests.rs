use super::*;
use serde_json::Value;

#[path = "../../test-vectors/parser_cases.rs"]
mod parser_cases;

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

#[test]
fn dev_otp_decimal_rejection_is_exactly_uniform() {
    let mut counts = [0; 10];
    let mut rejected = 0;
    for byte in 0..=u8::MAX {
        if let Some(digit) = dev_decimal_digit(byte) {
            counts[usize::from(digit - b'0')] += 1;
        } else {
            rejected += 1;
        }
    }
    assert_eq!(counts, [25; 10]);
    assert_eq!(rejected, 6);
}

#[test]
fn dev_otp_preserves_leading_zero_and_rejects_without_bias() {
    fn wiped_on_drop<T: zeroize::ZeroizeOnDrop>(_: &T) {}
    let mut blocks = 0;
    let code = sample_dev_otp(|| {
        blocks += 1;
        let mut bytes = Zeroizing::new([255; 32]);
        if blocks == 1 {
            bytes[30..].copy_from_slice(&[0, 1]);
        } else if blocks == 2 {
            bytes[..4].copy_from_slice(&[2, 3, 4, 9]);
        }
        Ok(bytes)
    })
    .unwrap();
    assert_eq!(code.as_bytes(), b"012349");
    assert_eq!(blocks, 2);
    assert_eq!(format!("{code:?}"), "DevOtpCode(<redacted>)");
    wiped_on_drop(&code.0);
}

#[test]
fn dev_otp_random_source_errors_and_exhaustion_fail_closed() {
    assert!(matches!(
        sample_dev_otp(|| Err(RandomError)),
        Err(RandomError)
    ));
    let mut calls = 0;
    assert!(matches!(
        sample_dev_otp(|| {
            calls += 1;
            Ok(Zeroizing::new([250; 32]))
        }),
        Err(RandomError)
    ));
    assert_eq!(calls, MAX_DEV_OTP_RANDOM_BLOCKS);
}

#[test]
fn dev_otp_os_source_returns_six_ascii_digits() {
    for _ in 0..64 {
        let code = random_dev_otp_code().unwrap();
        assert_eq!(code.as_bytes().len(), 6);
        assert!(code.as_bytes().iter().all(u8::is_ascii_digit));
    }
}

#[test]
fn seeded_digest_inputs_preserve_length_and_authentication_boundaries() {
    let v = version(1);
    let digest_key = key(DigestPurpose::SessionToken, 1);
    let tag = digest_key.digest(&[b"synthetic-token"]);
    assert!(digest_key.verify(&[b"synthetic-token"], &tag));
    parser_cases::exercise(tag.as_bytes(), |bytes| {
        let parsed = DigestTag::from_stored(v, bytes);
        assert_eq!(parsed.is_some(), bytes.len() == TAG_BYTES);
        if let Some(parsed) = parsed {
            assert_eq!(parsed.as_bytes().as_slice(), bytes);
            assert!(!digest_key.verify(&[b"synthetic-token"], &parsed));
        }
    });
    let fake_material = [42; KEY_BYTES];
    parser_cases::exercise(&fake_material, |bytes| {
        assert_eq!(
            DigestKey::new(DigestPurpose::OtpCode, v, bytes).is_ok(),
            bytes.len() == KEY_BYTES
        );
    });
    parser_cases::exercise(&1_i32.to_le_bytes(), |bytes| {
        if let Ok(encoded) = <[u8; 4]>::try_from(bytes) {
            let raw = i32::from_le_bytes(encoded);
            assert_eq!(
                KeyVersion::new(raw).map(KeyVersion::get),
                (raw > 0).then_some(raw)
            );
        }
    });
}
