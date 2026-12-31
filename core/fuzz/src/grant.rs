//! Gói cấp khóa space (DVGR): chỉ gói nguyên vẹn mới được nhận.
use super::{edited, space};
use duovault_vault_crypto::DeviceId;
use duovault_vault_crypto::grant::{DeviceIdentity, GrantMemberStatus, MemberGrantSnapshot};
use duovault_vault_crypto::keys::ContainerKey;
use std::sync::OnceLock;

const MEMBERSHIP: u64 = 8;

struct Parties {
    owner: DeviceIdentity,
    member: DeviceIdentity,
    grant: Vec<u8>,
}

fn parties() -> &'static Parties {
    static PARTIES: OnceLock<Parties> = OnceLock::new();
    PARTIES.get_or_init(|| {
        let identity = |id| {
            DeviceIdentity::generate(DeviceId::new([id; 16]).expect("synthetic ID"))
                .expect("synthetic identity")
        };
        let (owner, member) = (identity(1), identity(2));
        let key = ContainerKey::generate(space(3)).expect("synthetic key");
        let snapshot = MemberGrantSnapshot::from_owner_view(
            key.scope(),
            MEMBERSHIP,
            owner.public(),
            member.public(),
            GrantMemberStatus::Active,
        );
        let grant = owner
            .grant(&key, member.public(), MEMBERSHIP, &snapshot)
            .expect("synthetic grant");
        Parties {
            owner,
            member,
            grant,
        }
    })
}

pub fn run(input: &[u8]) {
    let Some((&tag, bytes)) = input.split_first() else {
        return;
    };
    let p = parties();
    let accept = |bytes: &[u8]| {
        p.member
            .accept_grant(bytes, space(3), MEMBERSHIP, p.owner.public())
    };
    if tag % 2 == 0 {
        let candidate = edited(&p.grant, bytes);
        assert_eq!(accept(&candidate).is_ok(), candidate == p.grant);
    } else {
        // Byte tùy ý, không có chữ ký của chủ.
        assert!(accept(bytes).is_err() || bytes == p.grant);
    }
}
