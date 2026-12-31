use super::*;
use crate::file::ContentKind;
use crate::h5_exposure::{context, scope};
use crate::{ContainerKind, parser_cases};

#[test]
fn h5_authenticated_metadata_inner_reader_properties() {
    let s = scope(ContainerKind::Vault, 3, 1);
    let file = context(s, 4, ContentKind::Original);
    let root = ContainerKey::generate(s).unwrap();
    let (metadata, _) = root.create_metadata_key().unwrap();
    let label = file_label(Purpose::Metadata, s, &file).unwrap();
    let valid = metadata.seal(&file, b"synthetic metadata").unwrap();
    let seed = sealed::open(metadata.secret.expose(), &label, &valid).unwrap();
    let mut checked = 0;
    let check = |candidate: &[u8]| {
        let raw = sealed::seal(metadata.secret.expose(), &label, candidate).unwrap();
        let opened = metadata.open(&file, &raw);
        // Independent syntax oracle: exact declared len, canonical block size and zero tail.
        let expected = candidate
            .get(..4)
            .and_then(|b| <[u8; 4]>::try_from(b).ok())
            .map(u32::from_be_bytes)
            .map(|n| n as usize)
            .is_some_and(|n| {
                n <= MAX_METADATA_LEN
                    && (4 + n).next_multiple_of(256) == candidate.len()
                    && candidate
                        .get(4 + n..)
                        .is_some_and(|tail| tail.iter().all(|b| *b == 0))
            });
        assert_eq!(opened.is_ok(), expected);
        if let Ok(value) = opened {
            let round = metadata.seal(&file, &value).unwrap();
            let decoded = sealed::open(metadata.secret.expose(), &label, &round).unwrap();
            assert!(decoded.as_slice() == candidate);
        }
    };
    check(&seed);
    parser_cases::exercise(&seed, |candidate| {
        checked += 1;
        check(candidate);
    });
    assert_eq!(checked, 263);
}
