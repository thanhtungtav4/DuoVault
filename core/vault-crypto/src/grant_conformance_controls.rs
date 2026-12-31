//! Real grant checks against test-only copy of `DeviceIdentity::accept_grant`.
//! No runtime caller, snapshot source, or grant issuance policy is introduced.
use super::*;
use crate::FileId;
use crate::file::{
    ChunkSize, ContentKind, ContentSuite, EncryptedFile, FileContext, FileEncryptor,
};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Skip {
    Scope,
    Membership,
    Issuer,
    Device,
    Signature,
}

fn accept_copy(
    device: &DeviceIdentity,
    grant: &[u8],
    expected_scope: Scope,
    minimum_membership_version: u64,
    granter: &DevicePublicKeys,
    skip: Skip,
) -> Result<AcceptedGrant, Error> {
    let signed_len = grant
        .len()
        .checked_sub(SIGNATURE_LEN)
        .ok_or(Error::Malformed)?;
    let (signed, signature) = grant.split_at(signed_len);
    let mut input = Reader::new(signed);
    let header = GrantHeader::decode(&mut input)?;
    let encapsulated = input.take(ENCAPSULATED_LEN)?;
    let sealed = input.take(SEALED_KEY_LEN)?;
    input.end()?;
    if (skip != Skip::Scope && header.scope != expected_scope)
        || minimum_membership_version == 0
        || (skip != Skip::Membership && header.membership_version < minimum_membership_version)
        || (skip != Skip::Issuer && header.granter != granter.device)
        || (skip != Skip::Device
            && (header.recipient != device.public.device
                || header.recipient_fingerprint != device.public.fingerprint()))
    {
        return Err(Error::ContextMismatch);
    }
    if skip != Skip::Signature {
        granter.verify(
            GRANT_SIGN_LABEL,
            signed,
            signature.try_into().map_err(|_| Error::Malformed)?,
        )?;
    }
    let info = [GRANT_LABEL, header.encode().as_slice()].concat();
    let key = Zeroizing::new(
        hpke()?
            .open(
                encapsulated,
                &device.kem,
                &info,
                &[],
                sealed,
                None,
                None,
                None,
            )
            .map_err(|_| Error::Authentication)?,
    );
    Ok(AcceptedGrant {
        key: ContainerKey::from_slice(header.scope, &key)?,
        membership_version: header.membership_version,
    })
}

fn id(n: u8) -> DeviceId {
    DeviceId::new([n; 16]).unwrap()
}
fn identity(n: u8) -> DeviceIdentity {
    DeviceIdentity::generate(id(n)).unwrap()
}
fn same_material(n: u8) -> DeviceIdentity {
    DeviceIdentity::derive(
        id(n),
        &Secret::from_slice(&[51; 32]).unwrap(),
        Secret::from_slice(&[52; 32]).unwrap(),
    )
    .unwrap()
}
fn space(n: u8, epoch: u64) -> Scope {
    Scope::new(
        ContainerKind::Space,
        ContainerId::new([n; 16]).unwrap(),
        epoch,
    )
    .unwrap()
}

#[test]
fn v2_grant_gates_real_and_copies() {
    let owner = same_material(1);
    let recipient = identity(2);
    let old = ContainerKey::generate(space(5, 1)).unwrap();
    let view = MemberGrantSnapshot::from_owner_view(
        space(5, 1),
        7,
        owner.public(),
        recipient.public(),
        GrantMemberStatus::Active,
    );
    let raw = owner.grant(&old, recipient.public(), 7, &view).unwrap();
    // Scope and epoch are a single production Scope check; test both axes.
    for expected in [space(6, 1), space(5, 2)] {
        assert_eq!(
            recipient
                .accept_grant(&raw, expected, 7, owner.public())
                .err(),
            Some(Error::ContextMismatch)
        );
        let accepted =
            accept_copy(&recipient, &raw, expected, 7, owner.public(), Skip::Scope).unwrap();
        assert_eq!(accepted.key.scope(), space(5, 1));
    }
    assert_eq!(
        recipient
            .accept_grant(&raw, space(5, 1), 8, owner.public())
            .err(),
        Some(Error::ContextMismatch)
    );
    assert_eq!(
        accept_copy(
            &recipient,
            &raw,
            space(5, 1),
            8,
            owner.public(),
            Skip::Membership
        )
        .unwrap()
        .membership_version,
        7
    );
    // Model equality is stronger than actual caller floor contract: characterize.
    assert_eq!(
        recipient
            .accept_grant(&raw, space(5, 1), 6, owner.public())
            .unwrap()
            .membership_version,
        7
    );
}

#[test]
fn v2_grant_origin_and_device_real_and_copies() {
    let owner = same_material(1);
    let recipient = identity(2);
    let old = ContainerKey::generate(space(5, 1)).unwrap();
    let view = MemberGrantSnapshot::from_owner_view(
        space(5, 1),
        7,
        owner.public(),
        recipient.public(),
        GrantMemberStatus::Active,
    );
    let raw = owner.grant(&old, recipient.public(), 7, &view).unwrap();
    let issuer_alias = same_material(9);
    assert_eq!(
        recipient
            .accept_grant(&raw, space(5, 1), 7, issuer_alias.public())
            .err(),
        Some(Error::ContextMismatch)
    );
    assert_eq!(
        accept_copy(
            &recipient,
            &raw,
            space(5, 1),
            7,
            issuer_alias.public(),
            Skip::Issuer
        )
        .unwrap()
        .key
        .expose(),
        old.expose()
    );
    let mut edited = raw.clone();
    *edited.last_mut().unwrap() ^= 1;
    assert_eq!(
        recipient
            .accept_grant(&edited, space(5, 1), 7, owner.public())
            .err(),
        Some(Error::Authentication)
    );
    assert_eq!(
        accept_copy(
            &recipient,
            &edited,
            space(5, 1),
            7,
            owner.public(),
            Skip::Signature
        )
        .unwrap()
        .key
        .expose(),
        old.expose()
    );
    // Synthetic same private material with different DeviceId: cryptography
    // alone authenticates key, not the independent exact recipient identity.
    let member = same_material(3);
    let alias = same_material(4);
    let view = MemberGrantSnapshot::from_owner_view(
        space(5, 1),
        7,
        owner.public(),
        member.public(),
        GrantMemberStatus::Active,
    );
    let for_member = owner.grant(&old, member.public(), 7, &view).unwrap();
    assert_eq!(
        alias
            .accept_grant(&for_member, space(5, 1), 7, owner.public())
            .err(),
        Some(Error::ContextMismatch)
    );
    assert_eq!(
        accept_copy(
            &alias,
            &for_member,
            space(5, 1),
            7,
            owner.public(),
            Skip::Device
        )
        .unwrap()
        .key
        .expose(),
        old.expose()
    );
}

#[test]
fn v2_grant_fresh_material_and_wrong_recipient_control() {
    let owner = identity(1);
    let member = identity(2);
    let former = identity(3);
    let past = ContainerKey::generate(space(5, 1)).unwrap();
    let old_dek = crate::keys::FileKey::generate().unwrap();
    let fresh = ContainerKey::generate(space(5, 2)).unwrap();
    let file = FileContext {
        scope: fresh.scope(),
        file: FileId::new([61; 16]).unwrap(),
        object_version: 1,
        kind: ContentKind::Original,
    };
    let plain = b"synthetic conformance content";
    let (mut writer, new_dek) = FileEncryptor::create(
        file,
        ContentSuite::Aes256Gcm,
        ChunkSize::KiB64,
        plain.len() as u64,
        Vec::new(),
    )
    .unwrap();
    writer.write(plain).unwrap();
    let (_, bytes) = writer.finish().unwrap();
    let wrapped = fresh.wrap_file_key(&new_dek, &file).unwrap();
    let view = MemberGrantSnapshot::from_owner_view(
        space(5, 2),
        2,
        owner.public(),
        member.public(),
        GrantMemberStatus::Active,
    );
    let correct = owner.grant(&fresh, member.public(), 2, &view).unwrap();
    assert!(
        former
            .accept_grant(&correct, fresh.scope(), 2, owner.public())
            .is_err()
    );
    let accept = member
        .accept_grant(&correct, fresh.scope(), 2, owner.public())
        .unwrap();
    assert_eq!(accept.key.expose(), fresh.expose());
    let dek = accept.key.unwrap_file_key(&wrapped, &file).unwrap();
    let mut reader = EncryptedFile::open(bytes.as_slice(), &dek, &file).unwrap();
    let mut read = [0; 29];
    assert_eq!(reader.read_at(0, &mut read).unwrap(), plain.len());
    assert_eq!(&read[..plain.len()], plain);
    // The former member can relabel raw old material, yet fresh material denies.
    let old_relabel = ContainerKey::from_slice(fresh.scope(), past.expose()).unwrap();
    assert!(old_relabel.unwrap_file_key(&wrapped, &file).is_err());
    assert!(EncryptedFile::open(bytes.as_slice(), &old_dek, &file).is_err());
    // The independent active view authorizes only the intended member.
    assert_eq!(
        owner.grant(&fresh, former.public(), 2, &view).err(),
        Some(Error::ContextMismatch)
    );
    for status in [GrantMemberStatus::Revoked, GrantMemberStatus::Unknown] {
        let former_view = MemberGrantSnapshot::from_owner_view(
            space(5, 2),
            2,
            owner.public(),
            former.public(),
            status,
        );
        assert_eq!(
            owner.grant(&fresh, former.public(), 2, &former_view).err(),
            Some(Error::ContextMismatch)
        );
    }
    for version in [1, 3] {
        assert_eq!(
            owner.grant(&fresh, member.public(), version, &view).err(),
            Some(Error::ContextMismatch)
        );
    }
    // Broken rotation reuses publicized old key material: actual wrapping opens.
    let repeated = old_relabel.wrap_file_key(&new_dek, &file).unwrap();
    assert_eq!(
        old_relabel
            .unwrap_file_key(&repeated, &file)
            .unwrap()
            .expose(),
        new_dek.expose()
    );
    // Broken FileEncryptor::create copy uses old DEK instead of fresh RNG;
    // with_material is the actual implementation used by FileEncryptor.
    let mut reused = FileEncryptor::with_material(
        file,
        ContentSuite::Aes256Gcm,
        ChunkSize::KiB64,
        plain.len() as u64,
        Vec::new(),
        &old_dek,
        crate::random().unwrap(),
        crate::random().unwrap(),
    )
    .unwrap();
    reused.write(plain).unwrap();
    let (_, reused_bytes) = reused.finish().unwrap();
    let mut reused_reader = EncryptedFile::open(reused_bytes.as_slice(), &old_dek, &file).unwrap();
    assert_eq!(reused_reader.read_at(0, &mut read).unwrap(), plain.len());
    assert_eq!(&read[..plain.len()], plain);
}
