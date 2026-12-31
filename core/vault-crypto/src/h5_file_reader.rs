//! Direct structural header and authenticated chunk-body corpus.
use super::*;
use crate::ContainerKind;
use crate::h5_exposure::{Fixture, scope};
use crate::parser_cases;

#[test]
fn h5_header_canonical_reader_and_authenticated_chunk_body_properties() {
    for suite in [ContentSuite::Aes256Gcm, ContentSuite::XChaCha20Poly1305] {
        let fixture = Fixture::new(scope(ContainerKind::Vault, 20, 1), suite);
        let object = &fixture.objects[0];
        let seed = &object.bytes[..HEADER_LEN];
        let mut count = 0;
        parser_cases::exercise(seed, |bytes| {
            count += 1;
            if let Ok(raw) = <&[u8; HEADER_LEN]>::try_from(bytes)
                && let Ok((decoded, commitment)) = Header::decode(raw)
            {
                assert_eq!(
                    decoded.encode_fields().as_slice(),
                    &bytes[..HEADER_LEN - COMMITMENT_LEN]
                );
                assert_eq!(commitment.as_slice(), &bytes[HEADER_LEN - COMMITMENT_LEN..]);
            }
        });
        assert_eq!(count, 263);
        let (header, _) = Header::decode(seed.try_into().unwrap()).unwrap();
        let key = FileKey::generate().unwrap();
        let body = [1u64.to_be_bytes().as_slice(), &[7, 0]].concat();
        let mut count = 0;
        let check = |inner: &[u8]| {
            let (stream, raw) = header.derive(&key).unwrap();
            let mut block = inner.to_vec();
            stream.seal(0, true, &mut block).unwrap();
            let ciphertext = [raw.as_slice(), &block].concat();
            let observed = EncryptedFile::open(ciphertext.as_slice(), &key, &header.context)
                .and_then(|mut file| {
                    file.verify_all()?;
                    Ok(file.layout().content_len())
                });
            // Expected structure from actual byte count, declared length and
            // zero padding; a valid tag does not make noncanonical data valid.
            let prefix = inner
                .get(..8)
                .and_then(|b| <[u8; 8]>::try_from(b).ok())
                .map(u64::from_be_bytes);
            let expected = prefix.filter(|&n| {
                let Some(end) = usize::try_from(n).ok().and_then(|n| n.checked_add(8)) else {
                    return false;
                };
                Layout::new(n, header.chunk)
                    .is_ok_and(|layout| layout.encrypted_len() == ciphertext.len() as u64)
                    && inner
                        .get(end..)
                        .is_some_and(|tail| tail.iter().all(|v| *v == 0))
            });
            assert_eq!(observed.ok(), expected);
        };
        check(&body);
        parser_cases::exercise(&body, |candidate| {
            count += 1;
            check(candidate);
        });
        assert_eq!(count, 263);
    }
}
