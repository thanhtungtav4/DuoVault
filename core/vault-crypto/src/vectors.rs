//! Đối chiếu với `core/test-vectors/vault-crypto-v1.json`, do một bản cài đặt
//! Python độc lập sinh ra. Cùng bộ này chạy trên máy, iOS và Android.

use serde_json::Value;

use crate::backup::Backup;
use crate::file::{ChunkSize, ContentSuite, EncryptedFile, FileContext, FileEncryptor};
use crate::grant::{DeviceIdentity, DevicePublicKeys};
use crate::keys::{ContainerKey, FileKey, Secret};
use crate::manifest::{Anchor, Change, Entry, Manifest, SignedHead, Trust};
use crate::pairing::PairingOffer;
use crate::sealed::{self, Label, Material, Purpose};
use crate::slots::{DeviceWrapKey, RecoveryKey, open_with_password};
use crate::vault::Vault;
use crate::{DeviceId, Scope, TransferId, codec::Reader};

fn vectors() -> Value {
    serde_json::from_str(include_str!("../../test-vectors/vault-crypto-v1.json")).unwrap()
}

fn hex(value: &Value) -> Vec<u8> {
    let text = value.as_str().expect("chuỗi hex");
    assert!(text.len().is_multiple_of(2));
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

fn array<const N: usize>(value: &Value) -> [u8; N] {
    hex(value).try_into().unwrap()
}

fn int(value: &Value) -> u64 {
    value.as_u64().unwrap()
}

fn list(value: &Value) -> &Vec<Value> {
    let list = value.as_array().unwrap();
    assert!(!list.is_empty());
    list
}

fn scope(value: &Value) -> Scope {
    Scope::decode(&mut Reader::new(&hex(value))).unwrap()
}

fn context(all: &Value) -> FileContext {
    FileContext::decode(&mut Reader::new(&hex(&all["file_context"]))).unwrap()
}

#[allow(clippy::cast_possible_truncation)]
fn content(len: u64) -> Vec<u8> {
    (0..len)
        .map(|i| ((i * 31) ^ (i >> 8) ^ (i >> 16)) as u8)
        .collect()
}

fn identity(value: &Value) -> DeviceIdentity {
    DeviceIdentity::derive(
        DeviceId::new(array(&value["id"])).unwrap(),
        &Secret::from_slice(&hex(&value["signing_seed"])).unwrap(),
        Secret::from_slice(&hex(&value["kem_seed"])).unwrap(),
    )
    .unwrap()
}

/// Hộp theo tên: nội dung rõ và bản mã.
fn boxed(all: &Value, name: &str) -> (Vec<u8>, Vec<u8>) {
    let case = list(&all["sealed"]).iter().find(|c| c["name"] == name);
    let case = case.unwrap();
    (hex(&case["plaintext"]), hex(&case["sealed"]))
}

#[test]
fn files_match() {
    let all = vectors();
    let context = context(&all);
    for case in list(&all["files"]) {
        let suite = match int(&case["suite"]) {
            1 => ContentSuite::Aes256Gcm,
            2 => ContentSuite::XChaCha20Poly1305,
            other => panic!("suite {other}"),
        };
        let chunk = match int(&case["chunk_log2"]) {
            16 => ChunkSize::KiB64,
            17 => ChunkSize::KiB128,
            other => panic!("chunk {other}"),
        };
        let key = FileKey::fixed(array(&case["key"]));
        let plain = content(int(&case["content_len"]));
        let mut writer = FileEncryptor::with_material(
            context,
            suite,
            chunk,
            plain.len() as u64,
            Vec::new(),
            &key,
            array(&case["salt"]),
            array(&case["nonce_prefix"]),
        )
        .unwrap();
        writer.write(&plain).unwrap();
        let (digest, bytes) = writer.finish().unwrap();
        assert_eq!(bytes[..143], hex(&case["header"]));
        assert_eq!(digest.encrypted_len, int(&case["encrypted_len"]));
        assert_eq!(digest.encrypted_sha256, array(&case["encrypted_sha256"]));
        if !case["encrypted"].is_null() {
            assert_eq!(bytes, hex(&case["encrypted"]));
        }
        let mut file = EncryptedFile::open(bytes.as_slice(), &key, &context).unwrap();
        let mut out = vec![0; plain.len()];
        assert_eq!(file.read_at(0, &mut out).unwrap(), plain.len());
        assert_eq!(out, plain);
    }
}

#[test]
fn sealed_boxes_match() {
    let all = vectors();
    for case in list(&all["sealed"]) {
        let sealed = hex(&case["sealed"]);
        let purpose = [
            Purpose::FileKey,
            Purpose::MetadataKey,
            Purpose::Metadata,
            Purpose::VaultKeyByPassword,
            Purpose::VaultKeyByRecovery,
            Purpose::VaultKeyByDevice,
            Purpose::DeviceIdentity,
        ]
        .into_iter()
        .find(|p| *p as u64 == int(&case["purpose"]))
        .unwrap();
        let bound = hex(&case["bound"]);
        let label = Label {
            purpose,
            scope: Scope::decode(&mut Reader::new(&sealed[9..])).unwrap(),
            subject: array(&case["subject"]),
            version: int(&case["version"]),
            bound: &bound,
        };
        let material = Material {
            salt: array(&case["salt"]),
            nonce: array(&case["nonce"]),
        };
        let (key, plain) = (array(&case["key"]), hex(&case["plaintext"]));
        let ours = sealed::seal_with(&key, &label, &plain, &material).unwrap();
        assert_eq!(ours, sealed, "{}", case["name"]);
        assert_eq!(*sealed::open(&key, &label, &sealed).unwrap(), plain);
    }
}

/// Các hộp trên mở được bằng API công khai, với đúng nhãn mà API tự dựng.
#[test]
fn key_tree_opens_the_boxes() {
    let all = vectors();
    let context = context(&all);
    let space_key = hex(&all["grant"]["space_key"]);
    let space = ContainerKey::from_slice(scope(&all["space_scope"]), &space_key).unwrap();
    let (plain, sealed) = boxed(&all, "file_key");
    let file_key = space.unwrap_file_key(&sealed, &context).unwrap();
    assert_eq!(file_key.expose().as_slice(), plain);
    let metadata = space
        .unwrap_metadata_key(&boxed(&all, "metadata_key").1)
        .unwrap()
        .open(&context, &boxed(&all, "metadata").1)
        .unwrap();
    assert_eq!(metadata.as_slice(), "ảnh giả.jpg".as_bytes());

    let vault = scope(&all["vault_scope"]);
    let (vault_key, by_recovery) = boxed(&all, "recovery_slot");
    let recovery = RecoveryKey::fixed(array(&all["recovery"]["key"]));
    let display = all["recovery"]["display"].as_str().unwrap();
    assert_eq!(recovery.to_display().as_str(), display);
    let opened = RecoveryKey::from_display(display)
        .unwrap()
        .open_vault_key(&by_recovery, vault, 4)
        .unwrap();
    assert_eq!(opened.expose().as_slice(), vault_key);

    let owner = &all["devices"][0];
    let wrap = list(&all["sealed"])
        .iter()
        .find(|case| case["name"] == "device_slot")
        .map(|case| hex(&case["key"]))
        .unwrap();
    let wrap =
        DeviceWrapKey::from_hardware(DeviceId::new(array(&owner["id"])).unwrap(), &wrap).unwrap();
    let opened = wrap
        .open_vault_key(&boxed(&all, "device_slot").1, vault)
        .unwrap();
    assert_eq!(opened.expose().as_slice(), vault_key);
    let stored = DeviceIdentity::open(&boxed(&all, "device_identity").1, &wrap).unwrap();
    assert_eq!(stored.public().to_bytes(), hex(&owner["public"]));
}

#[test]
fn password_slot_opens() {
    let all = vectors();
    let case = &all["password"];
    let key = open_with_password(
        &hex(&case["slot"]),
        case["password"].as_str().unwrap(),
        scope(&all["vault_scope"]),
        int(&case["slot_version"]),
    )
    .unwrap();
    assert_eq!(key.expose().as_slice(), hex(&case["vault_key"]));
}

/// Gói do Python tạo (ML-KEM-768, X25519, X-Wing và HPKE viết riêng) mở được ở đây.
#[test]
fn devices_and_grant_match() {
    let all = vectors();
    for case in list(&all["devices"]) {
        let device = identity(case);
        assert_eq!(device.public().to_bytes(), hex(&case["public"]));
        assert_eq!(device.public().fingerprint(), array(&case["fingerprint"]));
    }
    let owner = DevicePublicKeys::from_bytes(&hex(&all["devices"][0]["public"])).unwrap();
    let member = identity(&all["devices"][1]);
    let case = &all["grant"];
    let space = scope(&all["space_scope"]);
    let accepted = member
        .accept_grant(
            &hex(&case["grant"]),
            space,
            int(&case["membership_version"]),
            &owner,
        )
        .unwrap();
    assert_eq!(accepted.key.scope(), space);
    assert_eq!(accepted.key.expose().as_slice(), hex(&case["space_key"]));
    assert_eq!(
        accepted.membership_version,
        int(&case["membership_version"])
    );
}

#[test]
fn manifests_match() {
    let all = vectors();
    let owner = identity(&all["devices"][0]);
    let space = scope(&all["space_scope"]);
    let mut anchor: Option<Anchor> = None;
    for case in list(&all["manifests"]) {
        let bytes = hex(&case["manifest"]);
        let (manifest, next, trust) = Manifest::open(&bytes, &space, anchor.as_ref(), &[], |_| {
            Some(owner.public())
        })
        .unwrap();
        assert_eq!(trust == Trust::Anchored, anchor.is_some());
        assert_eq!(next.head_hash(), array(&case["head_hash"]));
        // Ed25519 tất định: ký lại cùng nội dung phải ra đúng từng byte.
        let head = manifest.head();
        let change = Change {
            scope: head.scope,
            policy_version: head.policy_version,
            membership_version: head.membership_version,
            created_at: head.created_at,
        };
        let entries: Vec<Entry> = manifest.entries().to_vec();
        let again = Manifest::sign(&owner, anchor.as_ref(), change, entries).unwrap();
        assert_eq!(again, bytes);
        let link = Manifest::head_bytes(&bytes).unwrap();
        SignedHead::verify(link, |_| Some(owner.public())).unwrap();
        anchor = Some(next);
    }
    assert_eq!(anchor.unwrap().to_bytes(), hex(&all["anchor"]));
}

/// Python đóng vai máy cũ, viết riêng cả Noise lẫn X-Wing.
#[test]
fn pairing_and_transfer_match() {
    let all = vectors();
    let case = &all["transfer"];
    let phone = identity(&all["devices"][1]);
    let owner = identity(&all["devices"][0]).public().clone();
    let expires_at = int(&case["expires_at"]);
    let offer = PairingOffer::with_material(
        &phone,
        TransferId::new(array(&case["transfer_id"])).unwrap(),
        expires_at,
        Secret::from_slice(&hex(&case["qr_secret"])).unwrap(),
        Secret::from_slice(&hex(&case["code_nonce"])).unwrap(),
        &Secret::from_slice(&hex(&case["offer_kem_seed"])).unwrap(),
    )
    .unwrap();
    assert_eq!(offer.offer(), hex(&case["offer"]));
    assert_eq!(*offer.qr(), hex(&case["qr"]));
    let (pairing, reply) = offer
        .respond_with(
            &hex(&case["first"]),
            expires_at - 1,
            Some(&array(&case["reply_ephemeral"])),
        )
        .unwrap();
    assert_eq!(reply, hex(&case["reply"]));
    assert_eq!(pairing.code().as_str(), case["code"]);
    let mut incoming = pairing
        .receive(&hex(&case["final"]), &phone, expires_at - 1)
        .unwrap();
    let proof = incoming
        .confirm_screen(case["code"].as_str().unwrap(), &owner, expires_at - 1)
        .unwrap();
    let incoming = incoming.confirm(&[owner], proof, expires_at - 1).unwrap();
    assert_eq!(incoming.terms().to_bytes(), hex(&case["terms"]));
    let mut received = incoming.open_package(&hex(&case["package"])).unwrap();
    let object = hex(&all["vault_object"]);
    let file = *received.checklist().remaining().next().unwrap();
    received.verify_object(&file, &object.as_slice()).unwrap();
    let (vault, receipt) = received.finish(&phone).unwrap();
    let vault = vault.into_vault();
    assert_eq!(receipt, hex(&case["receipt"]));
    assert_vault(&vault, &object);
}

#[test]
fn backup_opens() {
    let all = vectors();
    let case = &all["backup"];
    let head = hex(&case["head"]);
    let backup = Backup::read(&head, scope(&all["vault_scope"]).id()).unwrap();
    assert_eq!(backup.version(), int(&case["version"]));
    assert_eq!(backup.created_at(), int(&case["created_at"]));
    let recovery = RecoveryKey::fixed(array(&all["recovery"]["key"]));
    let password = all["password"]["password"].as_str().unwrap();
    for vault in [
        backup.open_with_password(password, 9).unwrap(),
        backup.open_with_recovery_key(&recovery, 9).unwrap(),
    ] {
        assert_vault(&vault, &hex(&all["vault_object"]));
    }
}

fn assert_vault(vault: &Vault, object: &[u8]) {
    let entry = &vault.manifest.entries()[0];
    let key = vault
        .key
        .unwrap_file_key(&entry.wrapped_key, &entry.file)
        .unwrap();
    let mut out = [0; 13];
    let mut file = EncryptedFile::open(object, &key, &entry.file).unwrap();
    file.read_at(0, &mut out).unwrap();
    assert_eq!(out.as_slice(), content(13));
    let name = vault
        .metadata_key
        .open(&entry.file, &entry.sealed_metadata)
        .unwrap();
    assert_eq!(name.as_slice(), "ảnh giả.jpg".as_bytes());
}
