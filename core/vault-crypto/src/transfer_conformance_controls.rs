//! Test-only copy of `Terms::from_bytes`, with only scope-kind guard absent.
use super::*;
use crate::pairing::tests::Owner;

fn terms_without_scope(bytes: &[u8]) -> Result<Terms, Error> {
    let mut input = Reader::new(bytes);
    if input.begin(TERMS_MAGIC)? != SUITE {
        return Err(Error::UnsupportedSuite);
    }
    let terms = Terms {
        transfer: TransferId::new(input.array()?)?,
        session: input.array()?,
        destination: input.array()?,
        anchor: Anchor::from_bytes(input.take(ANCHOR_LEN)?)?,
        objects: input.u32()?,
        object_bytes: input.u64()?,
    };
    input.end()?;
    Ok(terms)
}

#[test]
fn v2_terms_scope_real_and_copy() {
    let owner = Owner::new();
    let phone = DeviceIdentity::generate(DeviceId::new([63; 16]).unwrap()).unwrap();
    let key = Secret::generate().unwrap();
    let (terms, _) = pack(
        &key,
        Session {
            transfer: TransferId::new([65; 16]).unwrap(),
            handshake_hash: [66; 32],
        },
        phone.public(),
        &owner.source(),
    )
    .unwrap();
    let mut bytes = terms.to_bytes();
    assert_eq!(Terms::from_bytes(&bytes).unwrap(), terms);
    let kind = 8 + 16 + 32 + 32 + 8;
    assert_eq!(bytes[kind], ContainerKind::Vault as u8);
    bytes[kind] = ContainerKind::Space as u8;
    assert_eq!(Terms::from_bytes(&bytes), Err(Error::Malformed));
    assert_eq!(
        terms_without_scope(&bytes).unwrap().anchor().scope().kind(),
        ContainerKind::Space
    );
    // Other real Vault::assemble guards still reject a wrong-scope package:
    // this isolates the model's Terms parse boundary, not a full acceptance.
}
