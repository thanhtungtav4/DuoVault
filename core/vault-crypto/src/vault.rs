//! Phần chung của chuyển két và sao lưu: một két đủ để mở trên máy khác.
//!
//! Tệp đi nguyên bản mã sẵn có, không mã hóa lại: thêm một lớp có đệm sẽ vượt
//! trần gói "dung lượng két + 5% + 16 MiB" (FR-02a). Thứ được bọc riêng là khóa
//! siêu dữ liệu, danh mục và khóa công khai của máy đã ký danh mục.

use std::collections::BTreeMap;

use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::codec::{Reader, Writer};
use crate::file::{EncryptedDigest, ReadAt};
use crate::grant::DevicePublicKeys;
use crate::keys::{ContainerKey, MetadataKey, WRAPPED_KEY_LEN};
use crate::manifest::{Anchor, Manifest};
use crate::{ContainerKind, Error, FileId};

/// Két cần đóng gói. `manifest` là đúng chuỗi byte đã ký.
#[derive(Clone, Copy)]
pub struct VaultSource<'a> {
    pub key: &'a ContainerKey,
    pub wrapped_metadata_key: &'a [u8],
    pub manifest: &'a [u8],
    /// Máy đã ký `manifest`; có thể là máy chính trước đây.
    pub signer: &'a DevicePublicKeys,
    /// Mốc máy này đang giữ. Danh mục khác mốc là bản cũ hoặc nhánh khác.
    pub anchor: &'a Anchor,
}

impl VaultSource<'_> {
    /// Kiểm trọn vẹn trước khi đóng gói: gói không mở được thì phải hỏng ngay
    /// ở máy còn giữ két, không phải lúc khôi phục.
    pub(crate) fn check(&self) -> Result<Vault, Error> {
        let vault = Vault::assemble(
            ContainerKey::from_slice(self.key.scope(), self.key.expose())?,
            self.wrapped_metadata_key,
            self.manifest,
            self.signer,
        )?;
        if vault.anchor == *self.anchor {
            Ok(vault)
        } else {
            Err(Error::RolledBack)
        }
    }

    pub(crate) fn encode(&self, out: &mut Writer) -> Result<(), Error> {
        if self.wrapped_metadata_key.len() != WRAPPED_KEY_LEN {
            return Err(Error::Malformed);
        }
        out.bytes(self.wrapped_metadata_key)
            .bytes(&self.signer.to_bytes())
            .bytes(self.manifest);
        Ok(())
    }
}

/// Két đã giải gói, mọi khóa tệp đã mở thử được.
#[derive(Debug)]
pub struct Vault {
    pub key: ContainerKey,
    pub metadata_key: MetadataKey,
    pub manifest: Manifest,
    pub anchor: Anchor,
    /// Bản bọc và chuỗi byte đã ký, để máy nhận lưu nguyên thay vì tự tạo lại.
    pub wrapped_metadata_key: Vec<u8>,
    pub signed_manifest: Vec<u8>,
    pub signer: DevicePublicKeys,
}

impl Vault {
    pub(crate) fn decode(key: ContainerKey, mut input: Reader<'_>) -> Result<Self, Error> {
        let wrapped_metadata_key = input.take(WRAPPED_KEY_LEN)?;
        let signer = DevicePublicKeys::from_bytes(input.take(DevicePublicKeys::ENCODED_LEN)?)?;
        Self::assemble(key, wrapped_metadata_key, input.rest(), &signer)
    }

    /// Không so mốc: máy nhận chưa có mốc nào. Chuyển két so với điều khoản, sao
    /// lưu so phiên bản.
    fn assemble(
        key: ContainerKey,
        wrapped_metadata_key: &[u8],
        signed_manifest: &[u8],
        signer: &DevicePublicKeys,
    ) -> Result<Self, Error> {
        let scope = key.scope();
        if scope.kind() != ContainerKind::Vault {
            return Err(Error::ContextMismatch);
        }
        let metadata_key = key.unwrap_metadata_key(wrapped_metadata_key)?;
        let (manifest, anchor, _) =
            Manifest::open(signed_manifest, &scope, None, &[], |_| Some(signer))?;
        if manifest.head().scope != scope {
            return Err(Error::ContextMismatch);
        }
        for entry in manifest.entries() {
            key.unwrap_file_key(&entry.wrapped_key, &entry.file)?;
        }
        Ok(Self {
            key,
            metadata_key,
            manifest,
            anchor,
            wrapped_metadata_key: wrapped_metadata_key.to_vec(),
            signed_manifest: signed_manifest.to_vec(),
            signer: signer.clone(),
        })
    }

    #[must_use]
    pub fn checklist(&self) -> Checklist {
        Checklist {
            pending: self
                .manifest
                .entries()
                .iter()
                .map(|entry| (entry.file.file, entry.digest))
                .collect(),
        }
    }
}

/// Tệp còn phải nhận và kiểm. Bị ngắt thì dựng lại và kiểm lại các tệp đã có
/// trên máy; không tin cờ "đã nhận" lưu từ trước.
#[derive(Debug)]
pub struct Checklist {
    pending: BTreeMap<FileId, EncryptedDigest>,
}

impl Checklist {
    /// Đối chiếu toàn bộ bản mã của một tệp với danh mục đã ký.
    ///
    /// # Errors
    /// [`Error::ContextMismatch`] khi tệp không có trong danh mục hoặc đã kiểm;
    /// [`Error::LengthMismatch`], [`Error::Authentication`] hoặc [`Error::Io`].
    pub fn verify(&mut self, file: &FileId, source: &impl ReadAt) -> Result<(), Error> {
        let expected = self.pending.get(file).ok_or(Error::ContextMismatch)?;
        if source.len()? != expected.encrypted_len {
            return Err(Error::LengthMismatch);
        }
        let mut hash = Sha256::new();
        let mut buffer = vec![0; 256 * 1024];
        let mut offset = 0;
        while offset < expected.encrypted_len {
            let left = usize::try_from(expected.encrypted_len - offset).unwrap_or(usize::MAX);
            let step = left.min(buffer.len());
            source.read_exact_at(offset, &mut buffer[..step])?;
            hash.update(&buffer[..step]);
            offset += step as u64;
        }
        if !bool::from(hash.finalize().ct_eq(&expected.encrypted_sha256)) {
            return Err(Error::Authentication);
        }
        self.pending.remove(file);
        Ok(())
    }

    /// Mã băm phải có của một tệp **chưa** kiểm.
    #[must_use]
    pub fn digest(&self, file: &FileId) -> Option<EncryptedDigest> {
        self.pending.get(file).copied()
    }

    #[must_use]
    pub fn remaining(&self) -> impl ExactSizeIterator<Item = &FileId> {
        self.pending.keys()
    }

    /// # Errors
    /// [`Error::Incomplete`] khi còn tệp chưa kiểm.
    pub fn finish(&self) -> Result<(), Error> {
        if self.pending.is_empty() {
            Ok(())
        } else {
            Err(Error::Incomplete)
        }
    }
}

pub(crate) fn encode_with_key(source: &VaultSource<'_>) -> Result<Zeroizing<Vec<u8>>, Error> {
    // Đủ chỗ từ đầu để khóa két không sót lại ở vùng nhớ cũ khi cấp phát lại.
    let mut plain = Zeroizing::new(Vec::with_capacity(
        32 + WRAPPED_KEY_LEN + DevicePublicKeys::ENCODED_LEN + source.manifest.len(),
    ));
    let mut rest = Writer::default();
    source.encode(&mut rest)?;
    plain.extend_from_slice(source.key.expose());
    plain.extend_from_slice(rest.as_slice());
    Ok(plain)
}

#[cfg(test)]
#[test]
fn seeded_authenticated_vault_inner_reader_roundtrips() {
    use crate::grant::DeviceIdentity;
    use crate::manifest::Change;
    use crate::{ContainerId, DeviceId, Scope, parser_cases};
    let scope = Scope::new(ContainerKind::Vault, ContainerId::new([9; 16]).unwrap(), 1).unwrap();
    let key = ContainerKey::from_slice(scope, &[6; 32]).unwrap();
    let signer = DeviceIdentity::generate(DeviceId::new([7; 16]).unwrap()).unwrap();
    let (_, wrapped_metadata_key) = key.create_metadata_key().unwrap();
    let manifest = Manifest::sign(
        &signer,
        None,
        Change {
            scope,
            membership_version: 1,
            policy_version: 1,
            created_at: 1,
        },
        Vec::new(),
    )
    .unwrap();
    let anchor = Manifest::open(&manifest, &scope, None, &[], |_| Some(signer.public()))
        .unwrap()
        .1;
    let mut writer = Writer::default();
    VaultSource {
        key: &key,
        wrapped_metadata_key: &wrapped_metadata_key,
        manifest: &manifest,
        signer: signer.public(),
        anchor: &anchor,
    }
    .encode(&mut writer)
    .unwrap();
    let encoded = writer.finish();
    assert!(
        Vault::decode(
            ContainerKey::from_slice(scope, &[6; 32]).unwrap(),
            Reader::new(&encoded)
        )
        .is_ok()
    );
    parser_cases::exercise(&encoded, |candidate| {
        // The compound inner structure is structural after its containing
        // AEAD is authenticated. Valid changed public key material isn't
        // automatically a parser error.
        if let Ok(parsed) = Vault::decode(
            ContainerKey::from_slice(scope, &[6; 32]).unwrap(),
            Reader::new(candidate),
        ) {
            assert_eq!(
                [
                    parsed.wrapped_metadata_key.as_slice(),
                    &parsed.signer.to_bytes(),
                    parsed.signed_manifest.as_slice()
                ]
                .concat(),
                candidate
            );
        }
    });
}
