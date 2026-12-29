//! Cây khóa, ba đường mở két và siêu dữ liệu.
#![allow(clippy::unwrap_used)]
mod common;

use common::{device, encrypt, file_in, scope, space, vault};
use duovault_vault_crypto::file::{ContentKind, ContentSuite, EncryptedFile};
use duovault_vault_crypto::keys::{ContainerKey, MAX_METADATA_LEN, WRAPPED_KEY_LEN};
use duovault_vault_crypto::slots::{
    DeviceWrapKey, PasswordCost, RecoveryKey, open_with_password, seal_with_password,
};
use duovault_vault_crypto::{ContainerKind, Error};

const LOW: PasswordCost = PasswordCost::MINIMUM;

/// Hai khóa bằng nhau khi khóa này mở được thứ khóa kia bọc.
fn same_key(a: &ContainerKey, b: &ContainerKey) -> bool {
    let (_, wrapped) = a.create_metadata_key().unwrap();
    b.unwrap_metadata_key(&wrapped).is_ok()
}

#[test]
fn a_file_opens_through_the_whole_tree() {
    let context = file_in(space(4), 1);
    let (bytes, key, _) = encrypt(context, ContentSuite::XChaCha20Poly1305, b"fake photo");
    let container = ContainerKey::generate(space(4)).unwrap();
    let wrapped = container.wrap_file_key(&key, &context).unwrap();
    assert_eq!(wrapped.len(), WRAPPED_KEY_LEN);
    let key = container.unwrap_file_key(&wrapped, &context).unwrap();
    let mut out = [0; 10];
    let mut file = EncryptedFile::open(bytes.as_slice(), &key, &context).unwrap();
    file.read_at(0, &mut out).unwrap();
    assert_eq!(&out, b"fake photo");
}

#[test]
fn wrapped_keys_are_bound_to_their_file_scope_and_purpose() {
    let context = file_in(space(4), 1);
    let (_, key, _) = encrypt(context, ContentSuite::Aes256Gcm, b"x");
    let container = ContainerKey::generate(space(4)).unwrap();
    let wrapped = container.wrap_file_key(&key, &context).unwrap();

    let mut version = context;
    version.object_version = 2;
    for other in [file_in(space(4), 2), file_in(space(5), 1), version] {
        assert_eq!(
            container.unwrap_file_key(&wrapped, &other).err(),
            Some(Error::ContextMismatch)
        );
    }
    // Loại nội dung không nằm trong header hộp nhưng vẫn bị ràng buộc.
    let mut kind = context;
    kind.kind = ContentKind::Thumbnail;
    assert_eq!(
        container.unwrap_file_key(&wrapped, &kind).err(),
        Some(Error::Authentication)
    );
    assert_eq!(
        container.unwrap_metadata_key(&wrapped).err(),
        Some(Error::ContextMismatch)
    );
    assert_eq!(
        container.wrap_file_key(&key, &file_in(space(5), 1)).err(),
        Some(Error::ContextMismatch)
    );
    let stranger = ContainerKey::generate(space(4)).unwrap();
    assert_eq!(
        stranger.unwrap_file_key(&wrapped, &context).err(),
        Some(Error::Authentication)
    );
}

#[test]
fn every_byte_of_a_sealed_box_is_authenticated() {
    let container = ContainerKey::generate(vault()).unwrap();
    let (_, wrapped) = container.create_metadata_key().unwrap();
    for position in 0..wrapped.len() {
        let mut bad = wrapped.clone();
        bad[position] ^= 1;
        assert!(container.unwrap_metadata_key(&bad).is_err(), "{position}");
        assert!(container.unwrap_metadata_key(&wrapped[..position]).is_err());
    }
    let longer = [&wrapped[..], &[0]].concat();
    assert!(container.unwrap_metadata_key(&longer).is_err());
}

#[test]
fn all_three_paths_open_the_same_vault_key() {
    let key = ContainerKey::generate(vault()).unwrap();
    let recovery = RecoveryKey::generate().unwrap();
    let hardware = DeviceWrapKey::generate(device(3)).unwrap();
    let by_password = seal_with_password(&key, "fake-mật-khẩu", LOW, 1).unwrap();
    let by_recovery = recovery.seal_vault_key(&key, 1).unwrap();
    let by_device = hardware.seal_vault_key(&key).unwrap();

    let restored = RecoveryKey::from_display(&recovery.to_display()).unwrap();
    let reloaded = DeviceWrapKey::from_hardware(device(3), hardware.expose_for_hardware()).unwrap();
    for opened in [
        open_with_password(&by_password, "fake-mật-khẩu", vault(), 1).unwrap(),
        restored.open_vault_key(&by_recovery, vault(), 1).unwrap(),
        reloaded.open_vault_key(&by_device, vault()).unwrap(),
    ] {
        assert!(same_key(&key, &opened));
        assert_eq!(opened.scope(), vault());
    }

    // Không đường nào mở được khe của đường khác, phiên bản khác hay máy khác.
    assert!(restored.open_vault_key(&by_device, vault(), 1).is_err());
    assert_eq!(
        restored.open_vault_key(&by_recovery, vault(), 2).err(),
        Some(Error::ContextMismatch)
    );
    let elsewhere =
        DeviceWrapKey::from_hardware(device(4), hardware.expose_for_hardware()).unwrap();
    assert_eq!(
        elsewhere.open_vault_key(&by_device, vault()).err(),
        Some(Error::ContextMismatch)
    );
}

#[test]
fn password_slots_reject_wrong_input_and_tampering() {
    let key = ContainerKey::generate(vault()).unwrap();
    let slot = seal_with_password(&key, "fake-password", LOW, 5).unwrap();
    assert_eq!(
        open_with_password(&slot, "fake-Password", vault(), 5).err(),
        Some(Error::Authentication)
    );
    assert_eq!(
        open_with_password(&slot, "fake-password", vault(), 4).err(),
        Some(Error::ContextMismatch)
    );
    // Tăng số lượt hoặc đổi salt trong header đều bị phát hiện.
    for position in [15, 25] {
        let mut bad = slot.clone();
        bad[position] ^= 1;
        assert!(open_with_password(&bad, "fake-password", vault(), 5).is_err());
    }
    // Khe tráo tham số khổng lồ bị chặn trước khi cấp phát bộ nhớ.
    let mut bomb = slot.clone();
    bomb[8..12].copy_from_slice(&u32::MAX.to_be_bytes());
    assert_eq!(
        open_with_password(&bomb, "fake-password", vault(), 5).err(),
        Some(Error::LimitExceeded)
    );
    // Ngay trên trần từng tham số cũng bị chặn, đúng trần thì được nhận.
    let top = (256 * 1024, 4, 4);
    assert!(PasswordCost::new(top.0, top.1, top.2).is_ok());
    for (at, value) in [(8, top.0 + 1), (12, top.1 + 1), (16, top.2 + 1)] {
        let mut above = slot.clone();
        above[at..at + 4].copy_from_slice(&value.to_be_bytes());
        assert_eq!(
            open_with_password(&above, "fake-password", vault(), 5).err(),
            Some(Error::LimitExceeded)
        );
    }
    let mut weak = slot.clone();
    weak[8..12].copy_from_slice(&8u32.to_be_bytes());
    assert_eq!(
        open_with_password(&weak, "fake-password", vault(), 5).err(),
        Some(Error::WeakParameters)
    );
    assert_eq!(
        seal_with_password(&key, "", LOW, 1).err(),
        Some(Error::WeakParameters)
    );
    let space_key = ContainerKey::generate(space(1)).unwrap();
    assert_eq!(
        seal_with_password(&space_key, "fake", LOW, 1).err(),
        Some(Error::ContextMismatch)
    );
}

#[test]
fn the_same_vietnamese_password_opens_from_either_keyboard() {
    let key = ContainerKey::generate(vault()).unwrap();
    let composed = "ti\u{1ebf}ng Vi\u{1ec7}t";
    let decomposed = "tie\u{302}\u{301}ng Vie\u{323}\u{302}t";
    assert_ne!(composed, decomposed);
    let slot = seal_with_password(&key, composed, LOW, 1).unwrap();
    assert!(same_key(
        &key,
        &open_with_password(&slot, decomposed, vault(), 1).unwrap()
    ));
}

#[test]
fn recovery_key_text_tolerates_handwriting_but_not_mistakes() {
    let key = RecoveryKey::generate().unwrap();
    let text = key.to_display();
    assert_eq!(text.len(), 69);
    assert!(text.split('-').all(|group| group.len() == 4));
    let sloppy = text
        .to_lowercase()
        .replace('-', " ")
        .replace('0', "o")
        .replace('1', "l");
    let same = RecoveryKey::from_display(&sloppy).unwrap();
    assert_eq!(same.to_display(), text);

    for position in (0..text.len()).filter(|p| text.as_bytes()[*p] != b'-') {
        let mut bad = text.as_bytes().to_vec();
        bad[position] = if bad[position] == b'7' { b'8' } else { b'7' };
        let bad = String::from_utf8(bad).unwrap();
        assert!(
            RecoveryKey::from_display(&bad).is_err(),
            "typo at {position}"
        );
    }
    let long = format!("{}0", *text);
    for bad in ["", &text[..68], long.as_str(), "ế", "UUUU"] {
        assert_eq!(RecoveryKey::from_display(bad).err(), Some(Error::Malformed));
    }
}

#[test]
fn metadata_hides_its_length_and_stays_with_its_file() {
    let container = ContainerKey::generate(space(2)).unwrap();
    let (key, wrapped) = container.create_metadata_key().unwrap();
    let context = file_in(space(2), 1);
    let short = key.seal(&context, b"a.jpg").unwrap();
    let longer = key
        .seal(&context, "tên ảnh giả dài hơn nhiều.jpg".as_bytes())
        .unwrap();
    assert_eq!(short.len(), longer.len());
    let reloaded = container.unwrap_metadata_key(&wrapped).unwrap();
    assert_eq!(
        reloaded.open(&context, &short).unwrap().as_slice(),
        b"a.jpg"
    );
    assert!(key.open(&file_in(space(2), 2), &short).is_err());
    for len in [0, 252, 253, MAX_METADATA_LEN] {
        let data = vec![7; len];
        let sealed = key.seal(&context, &data).unwrap();
        assert_eq!(key.open(&context, &sealed).unwrap().as_slice(), data);
    }
    assert_eq!(
        key.seal(&context, &vec![0; MAX_METADATA_LEN + 1]).err(),
        Some(Error::LimitExceeded)
    );
}

#[test]
fn debug_output_never_contains_key_bytes() {
    let key = ContainerKey::generate(scope(ContainerKind::Vault, 1, 1)).unwrap();
    let recovery = RecoveryKey::generate().unwrap();
    assert_eq!(format!("{key:?}"), "ContainerKey { .. }");
    assert_eq!(format!("{recovery:?}"), "RecoveryKey { .. }");
}
