//! Cấp khóa space và danh mục có chữ ký, gồm các kịch bản server độc hại.
#![allow(clippy::unwrap_used)]
mod common;

use std::collections::HashSet;

use common::{FixtureGrant, content, device, encrypt, file_in, scope, space, vault};
use duovault_vault_crypto::file::{ContentSuite, EncryptedDigest};
use duovault_vault_crypto::grant::{DeviceIdentity, DevicePublicKeys};
use duovault_vault_crypto::keys::ContainerKey;
use duovault_vault_crypto::manifest::{
    Anchor, Change, Entry, HEAD_LEN, MAX_MANIFEST_LEN, Manifest, SignedHead, Trust,
};
use duovault_vault_crypto::slots::DeviceWrapKey;
use duovault_vault_crypto::{ContainerKind, Error, FileId, Scope};

fn identity(id: u8) -> DeviceIdentity {
    DeviceIdentity::generate(device(id)).unwrap()
}

#[test]
fn a_member_receives_exactly_the_granted_key() {
    let (owner, member) = (identity(1), identity(2));
    let key = ContainerKey::generate(space(6)).unwrap();
    let grant = owner.fixture_grant(&key, member.public(), 9).unwrap();
    let accepted = member
        .accept_grant(&grant, space(6), 9, owner.public())
        .unwrap();
    assert_eq!(accepted.key.scope(), space(6));
    assert_eq!(accepted.membership_version, 9);
    let (_, wrapped) = key.create_metadata_key().unwrap();
    accepted.key.unwrap_metadata_key(&wrapped).unwrap();
}

#[test]
fn signed_grants_require_the_trusted_epoch_and_membership_floor() {
    let (owner, member) = (identity(1), identity(2));
    let old = ContainerKey::generate(space(2)).unwrap();
    let grant = owner.fixture_grant(&old, member.public(), 6).unwrap();
    let accept = |expected, minimum| member.accept_grant(&grant, expected, minimum, owner.public());
    assert!(accept(space(2), 6).is_ok());
    assert!(accept(space(2), 5).is_ok());
    for (expected, minimum) in [(space(1), 6), (space(3), 6), (space(2), 7), (space(2), 0)] {
        assert_eq!(
            accept(expected, minimum).err(),
            Some(Error::ContextMismatch)
        );
    }
    assert_eq!(
        owner.fixture_grant(&old, member.public(), 0).err(),
        Some(Error::ContextMismatch)
    );
}

#[test]
fn grants_reject_impostors_wrong_recipients_and_tampering() {
    let (owner, member, other) = (identity(1), identity(2), identity(3));
    let key = ContainerKey::generate(space(1)).unwrap();
    let grant = owner.fixture_grant(&key, member.public(), 1).unwrap();
    let accept = |who: &DeviceIdentity, grant: &[u8], from: &DevicePublicKeys| {
        who.accept_grant(grant, space(1), 1, from).err()
    };

    // Server tự tạo khóa space và mạo danh chủ: đúng ID, sai khóa ký.
    let server = identity(1);
    let forged = server
        .fixture_grant(
            &ContainerKey::generate(space(1)).unwrap(),
            member.public(),
            1,
        )
        .unwrap();
    assert_eq!(
        accept(&member, &forged, owner.public()),
        Some(Error::Authentication)
    );
    assert_eq!(
        accept(&other, &grant, owner.public()),
        Some(Error::ContextMismatch)
    );
    // Cùng ID thiết bị nhưng cặp khóa khác (máy bị cài lại, hoặc bị tráo khóa).
    assert_eq!(
        accept(&identity(2), &grant, owner.public()),
        Some(Error::ContextMismatch)
    );
    assert_eq!(
        accept(&member, &grant, other.public()),
        Some(Error::ContextMismatch)
    );
    assert_eq!(
        member
            .accept_grant(&grant, vault(), 1, owner.public())
            .err(),
        Some(Error::ContextMismatch)
    );
    for position in 0..grant.len() {
        let mut bad = grant.clone();
        bad[position] ^= 1;
        assert!(
            accept(&member, &bad, owner.public()).is_some(),
            "{position}"
        );
    }
    assert!(accept(&member, &[&grant[..], &[0]].concat(), owner.public()).is_some());
    assert_eq!(
        owner
            .fixture_grant(
                &ContainerKey::generate(vault()).unwrap(),
                member.public(),
                1
            )
            .err(),
        Some(Error::ContextMismatch)
    );
}

#[test]
fn device_identity_survives_storage_on_its_own_device_only() {
    let owner = identity(1);
    let member = identity(2);
    let wrap = DeviceWrapKey::generate(device(2)).unwrap();
    let stored = member.seal(&wrap).unwrap();
    let reloaded = DeviceIdentity::open(&stored, &wrap).unwrap();
    assert_eq!(reloaded.public(), member.public());
    let grant = owner
        .fixture_grant(
            &ContainerKey::generate(space(1)).unwrap(),
            member.public(),
            1,
        )
        .unwrap();
    reloaded
        .accept_grant(&grant, space(1), 1, owner.public())
        .unwrap();

    let foreign = DeviceWrapKey::generate(device(3)).unwrap();
    assert!(member.seal(&foreign).is_err());
    assert!(DeviceIdentity::open(&stored, &foreign).is_err());
    let same_id = DeviceWrapKey::generate(device(2)).unwrap();
    assert_eq!(
        DeviceIdentity::open(&stored, &same_id).err(),
        Some(Error::Authentication)
    );
}

#[test]
fn public_keys_round_trip_and_reject_weak_points() {
    let keys = identity(1).public().clone();
    let bytes = keys.to_bytes();
    assert_eq!(DevicePublicKeys::from_bytes(&bytes).unwrap(), keys);
    // Điểm bậc nhỏ (phần tử đơn vị) cho phép chữ ký hợp lệ với mọi thông điệp.
    let mut weak = bytes.clone();
    weak[24..56].fill(0);
    weak[24] = 1;
    assert_eq!(
        DevicePublicKeys::from_bytes(&weak).err(),
        Some(Error::Malformed)
    );
    assert!(DevicePublicKeys::from_bytes(&bytes[..bytes.len() - 1]).is_err());
    // Đổi bất kỳ phần nào của khóa là đổi mã băm đối chiếu.
    let mut other = bytes.clone();
    *other.last_mut().unwrap() ^= 1;
    if let Ok(other) = DevicePublicKeys::from_bytes(&other) {
        assert_ne!(other.fingerprint(), keys.fingerprint());
    }
}

struct Album {
    owner: DeviceIdentity,
    key: ContainerKey,
}

impl Album {
    fn new() -> Self {
        Self {
            owner: identity(1),
            key: ContainerKey::generate(space(1)).unwrap(),
        }
    }

    fn entry(&self, id: u8) -> Entry {
        let file = file_in(space(1), id);
        let (_, key, digest) = encrypt(file, ContentSuite::Aes256Gcm, &content(100));
        Entry {
            file,
            digest,
            wrapped_key: self.key.wrap_file_key(&key, &file).unwrap(),
            sealed_metadata: Vec::new(),
        }
    }

    fn sign(&self, anchor: Option<&Anchor>, ids: &[u8]) -> Vec<u8> {
        let entries = ids.iter().map(|id| self.entry(*id)).collect();
        Manifest::sign(&self.owner, anchor, change(space(1), 1), entries).unwrap()
    }

    fn open(
        &self,
        bytes: &[u8],
        anchor: Option<&Anchor>,
        links: &[SignedHead],
    ) -> Result<(Manifest, Anchor, Trust), Error> {
        Manifest::open(bytes, &space(1), anchor, links, |_| {
            Some(self.owner.public())
        })
    }

    fn link(&self, manifest: &[u8]) -> SignedHead {
        SignedHead::verify(Manifest::head_bytes(manifest).unwrap(), |_| {
            Some(self.owner.public())
        })
        .unwrap()
    }
}

fn change(scope: Scope, version: u64) -> Change {
    Change {
        scope,
        policy_version: version,
        membership_version: version,
        created_at: 1_800_000_000,
    }
}

#[test]
fn first_seen_manifest_cannot_go_below_the_passed_epoch_floor() {
    let album = Album::new();
    let bytes = album.sign(None, &[1]);
    let open = |floor| Manifest::open(&bytes, &floor, None, &[], |_| Some(album.owner.public()));
    assert_eq!(open(space(1)).unwrap().2, Trust::FirstSeen);
    assert_eq!(open(space(2)).err(), Some(Error::RolledBack));
}

#[test]
fn manifest_round_trips_and_reports_hidden_files() {
    let album = Album::new();
    let bytes = album.sign(None, &[3, 1, 2]);
    let (manifest, anchor, trust) = album.open(&bytes, None, &[]).unwrap();
    assert_eq!(trust, Trust::FirstSeen);
    assert_eq!(manifest.anchor(), anchor);
    assert_eq!(anchor.sequence(), 1);
    assert_eq!(manifest.entries().len(), 3);
    let id = |n: u8| FileId::new([n; 16]).unwrap();
    assert!(manifest.find(&id(2)).is_some() && manifest.find(&id(4)).is_none());
    assert_eq!(
        manifest.missing_from(&HashSet::from([id(1), id(3)])),
        [id(2)]
    );
    let entry = manifest.find(&id(1)).unwrap();
    assert!(entry.matches(&entry.digest));
    assert!(!entry.matches(&EncryptedDigest {
        encrypted_sha256: [0; 32],
        ..entry.digest
    }));
    assert_eq!(Anchor::from_bytes(&anchor.to_bytes()).unwrap(), anchor);
    // Danh mục rỗng cũng hợp lệ.
    let empty = album.sign(Some(&anchor), &[]);
    let (empty, _, trust) = album.open(&empty, Some(&anchor), &[]).unwrap();
    assert_eq!((empty.entries().len(), trust), (0, Trust::Anchored));
}

#[test]
fn server_cannot_roll_back_fork_or_skip() {
    let album = Album::new();
    let first = album.sign(None, &[1]);
    let (_, at_1, _) = album.open(&first, None, &[]).unwrap();
    let second = album.sign(Some(&at_1), &[1, 2]);
    let (_, at_2, _) = album.open(&second, Some(&at_1), &[]).unwrap();
    let third = album.sign(Some(&at_2), &[2]);

    // Cùng bản, xem lại: mốc giữ nguyên.
    assert_eq!(album.open(&second, Some(&at_2), &[]).unwrap().1, at_2);
    assert_eq!(
        album.open(&first, Some(&at_2), &[]).err(),
        Some(Error::RolledBack)
    );
    assert_eq!(
        album.open(&third, Some(&at_1), &[]).err(),
        Some(Error::MissingLinks)
    );
    let links = [album.link(&second)];
    let (_, at_3, trust) = album.open(&third, Some(&at_1), &links).unwrap();
    assert_eq!((at_3.sequence(), trust), (3, Trust::Anchored));

    // Hai bản số 2 đều do chủ ký: máy đã thấy bản này thì từ chối bản kia.
    let rival = album.sign(Some(&at_1), &[1, 9]);
    assert_eq!(
        album.open(&rival, Some(&at_2), &[]).err(),
        Some(Error::Forked)
    );
    // Bản nối tiếp nhánh kia cũng bị từ chối.
    let (_, rival_at_2, _) = album.open(&rival, Some(&at_1), &[]).unwrap();
    let rival_third = album.sign(Some(&rival_at_2), &[9]);
    assert_eq!(
        album.open(&rival_third, Some(&at_2), &[]).err(),
        Some(Error::Forked)
    );
    assert_eq!(
        album
            .open(&rival_third, Some(&at_1), &[album.link(&second)])
            .err(),
        Some(Error::Forked)
    );
}

#[test]
fn only_an_authorized_signer_of_this_container_is_accepted() {
    let album = Album::new();
    let bytes = album.sign(None, &[1]);
    let removed = Manifest::open(&bytes, &space(1), None, &[], |_| None).err();
    assert_eq!(removed, Some(Error::UnauthorizedSigner));
    let stranger = identity(5);
    let wrong_id = Manifest::open(&bytes, &space(1), None, &[], |_| Some(stranger.public()));
    assert_eq!(wrong_id.err(), Some(Error::UnauthorizedSigner));
    let impostor = identity(1);
    let wrong_key = Manifest::open(&bytes, &space(1), None, &[], |_| Some(impostor.public()));
    assert_eq!(wrong_key.err(), Some(Error::Authentication));
    let elsewhere = scope(ContainerKind::Space, 8, 1);
    let other = Manifest::open(&bytes, &elsewhere, None, &[], |_| {
        Some(album.owner.public())
    });
    assert_eq!(other.err(), Some(Error::ContextMismatch));
}

#[test]
fn manifest_bytes_are_fully_covered() {
    let album = Album::new();
    let bytes = album.sign(None, &[1, 2]);
    for position in 0..bytes.len() {
        let mut bad = bytes.clone();
        bad[position] ^= 1;
        assert!(album.open(&bad, None, &[]).is_err(), "{position}");
    }
    for cut in [0, HEAD_LEN, HEAD_LEN + 64, bytes.len() - 1] {
        assert!(album.open(&bytes[..cut], None, &[]).is_err());
    }
    assert!(album.open(&[&bytes[..], &[0]].concat(), None, &[]).is_err());
}

#[test]
fn versions_never_go_down_and_entries_must_be_sane() {
    let album = Album::new();
    let sign = |anchor: Option<&Anchor>, change, entries| {
        Manifest::sign(&album.owner, anchor, change, entries)
    };
    let first = sign(None, change(space(2), 5), vec![album.entry(1)]).unwrap();
    let (_, anchor, _) = album.open(&first, None, &[]).unwrap();
    let same = change(space(2), 5);
    let old_policy = Change {
        policy_version: 4,
        ..same
    };
    let old_membership = Change {
        membership_version: 4,
        ..same
    };
    for lower in [change(space(1), 5), old_policy, old_membership] {
        assert_eq!(
            sign(Some(&anchor), lower, vec![]).err(),
            Some(Error::RolledBack)
        );
    }
    let duplicate = vec![album.entry(1), album.entry(1)];
    let mut future = album.entry(1);
    future.file.scope = space(3);
    let mut foreign = album.entry(1);
    foreign.file.scope = vault();
    let mut unwrapped = album.entry(1);
    unwrapped.wrapped_key.pop();
    for bad in [duplicate, vec![future], vec![foreign], vec![unwrapped]] {
        assert_eq!(
            sign(Some(&anchor), change(space(2), 5), bad).err(),
            Some(Error::Malformed)
        );
    }
}

#[test]
fn links_without_an_anchor_and_oversized_manifests_are_refused() {
    let owner = identity(1);
    let change = Change {
        scope: space(1),
        policy_version: 1,
        membership_version: 1,
        created_at: 1,
    };
    let mut bytes = Manifest::sign(&owner, None, change, Vec::new()).unwrap();
    let head = Manifest::head_bytes(&bytes).unwrap();
    let link = SignedHead::verify(head, |_| Some(owner.public())).unwrap();
    let open = |bytes: &[u8], links: &[SignedHead]| {
        Manifest::open(bytes, &space(1), None, links, |_| Some(owner.public())).err()
    };
    assert_eq!(open(&bytes, &[]), None);
    assert_eq!(open(&bytes, &[link]), Some(Error::ContextMismatch));
    bytes.resize(MAX_MANIFEST_LEN + 1, 0);
    assert_eq!(open(&bytes, &[]), Some(Error::LimitExceeded));
}

/// Ký lại sau khi ghi lỗi: bản đầu chưa ai nhận, nên người dùng trung thực có hai
/// phần đầu khác nhau cùng số thứ tự mà space vẫn đi tiếp bình thường.
#[test]
fn signing_again_after_a_failed_write_never_locks_the_space() {
    let album = Album::new();
    let (_, at_1, _) = album.open(&album.sign(None, &[1]), None, &[]).unwrap();
    let sign_at = |created_at| {
        let change = Change {
            created_at,
            ..change(space(1), 1)
        };
        Manifest::sign(&album.owner, Some(&at_1), change, Vec::new()).unwrap()
    };
    let (lost, retried) = (sign_at(10), sign_at(11));
    let (lost, retried_head) = (album.link(&lost), album.link(&retried));
    assert_eq!(lost.head().sequence, retried_head.head().sequence);
    assert_ne!(lost.hash(), retried_head.hash());
    let (_, at_2, trust) = album.open(&retried, Some(&at_1), &[]).unwrap();
    assert_eq!((at_2.sequence(), trust), (2, Trust::Anchored));
}

/// Hai người sửa cùng lúc: chỉ một bản được nhận, người kia ký lại trên bản đó.
#[test]
fn two_members_editing_at_once_both_continue() {
    let album = Album::new();
    let member = identity(2);
    let first = album.sign(None, &[1]);
    let (_, at_1, _) = album.open(&first, None, &[]).unwrap();
    let open = |bytes: &[u8], anchor: &Anchor| {
        Manifest::open(bytes, &space(1), Some(anchor), &[], |head| {
            [album.owner.public(), member.public()]
                .into_iter()
                .find(|keys| keys.device() == head.signer)
        })
    };
    let by_member = |anchor: &Anchor| {
        let change = change(space(1), 1);
        Manifest::sign(&member, Some(anchor), change, vec![album.entry(3)]).unwrap()
    };
    let winner = album.sign(Some(&at_1), &[2]);
    let loser = by_member(&at_1);
    let (_, at_2, _) = open(&winner, &at_1).unwrap();
    // Bản thua không được lẻn vào, nhưng cũng không chặn lần ký lại của chính người đó.
    assert_eq!(open(&loser, &at_2).err(), Some(Error::Forked));
    let (_, at_3, trust) = open(&by_member(&at_2), &at_2).unwrap();
    assert_eq!((at_3.sequence(), trust), (3, Trust::Anchored));
}

/// Khóa KEM hỏng phải lộ ra lúc nhận khóa công khai, không phải lúc cấp khóa space.
#[test]
fn public_keys_with_a_broken_kem_part_are_refused() {
    let good = identity(1).public().to_bytes();
    assert!(DevicePublicKeys::from_bytes(&good).is_ok());
    let (mlkem, curve) = (8 + 16 + 32, 8 + 16 + 32 + 1184);
    assert_eq!(good.len(), curve + 32);
    // Hệ số ML-KEM 0xFFF, lớn hơn q = 3329.
    let mut bad = good.clone();
    bad[mlkem..mlkem + 2].fill(0xFF);
    assert_eq!(
        DevicePublicKeys::from_bytes(&bad).err(),
        Some(Error::Malformed)
    );
    // Đúng q cũng không phải dạng chuẩn.
    let mut bad = good.clone();
    bad[mlkem] = 0x01;
    bad[mlkem + 1] = bad[mlkem + 1] & 0xF0 | 0x0D;
    assert_eq!(
        DevicePublicKeys::from_bytes(&bad).err(),
        Some(Error::Malformed)
    );
    // Điểm X25519 bậc nhỏ: 0 và 1.
    for low in [0, 1] {
        let mut bad = good.clone();
        bad[curve..].fill(0);
        bad[curve] = low;
        assert_eq!(
            DevicePublicKeys::from_bytes(&bad).err(),
            Some(Error::Malformed)
        );
    }
}

#[test]
fn v4_grant_checks_current_member_snapshot_before_signing() {
    use duovault_vault_crypto::grant::{GrantMemberStatus, MemberGrantSnapshot};
    let (owner, member, other) = (identity(1), identity(2), identity(3));
    let wrong_issuer = identity(1);
    let replacement = identity(2);
    let key = ContainerKey::generate(space(6)).unwrap();
    let view = |scope, version, issuer: &DevicePublicKeys, recipient: &DevicePublicKeys, status| {
        MemberGrantSnapshot::from_owner_view(scope, version, issuer, recipient, status)
    };
    let active = GrantMemberStatus::Active;
    let good = view(key.scope(), 9, owner.public(), member.public(), active);
    let grant = owner.grant(&key, member.public(), 9, &good).unwrap();
    assert!(
        member
            .accept_grant(&grant, key.scope(), 9, owner.public())
            .is_ok()
    );
    for bad in [
        view(space(5), 9, owner.public(), member.public(), active),
        view(
            scope(ContainerKind::Space, 8, 6),
            9,
            owner.public(),
            member.public(),
            active,
        ),
        view(key.scope(), 8, owner.public(), member.public(), active),
        view(key.scope(), 10, owner.public(), member.public(), active),
        view(
            key.scope(),
            9,
            wrong_issuer.public(),
            member.public(),
            active,
        ),
        view(key.scope(), 9, owner.public(), replacement.public(), active),
        view(key.scope(), 9, owner.public(), other.public(), active),
        view(
            key.scope(),
            9,
            owner.public(),
            member.public(),
            GrantMemberStatus::Revoked,
        ),
        view(
            key.scope(),
            9,
            owner.public(),
            member.public(),
            GrantMemberStatus::Unknown,
        ),
    ] {
        assert_eq!(
            owner.grant(&key, member.public(), 9, &bad).err(),
            Some(Error::ContextMismatch)
        );
    }
    let zero = view(key.scope(), 0, owner.public(), member.public(), active);
    assert_eq!(
        owner.grant(&key, member.public(), 0, &zero).err(),
        Some(Error::ContextMismatch)
    );
    let vault = ContainerKey::generate(vault()).unwrap();
    let not_space = view(vault.scope(), 9, owner.public(), member.public(), active);
    assert_eq!(
        owner.grant(&vault, member.public(), 9, &not_space).err(),
        Some(Error::ContextMismatch)
    );
}
