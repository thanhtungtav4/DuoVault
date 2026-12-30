//! Danh mục của két hoặc space: phần đầu có chữ ký, nối thành chuỗi băm.
//!
//! ```text
//! phần đầu (cố định) | chữ ký 64 | mục 1 | mục 2 | …
//! ```
//!
//! Phần đầu chứa mã băm của mọi mục và mã băm phần đầu trước. Máy bỏ lỡ vài bản
//! chỉ cần tải các phần đầu ở giữa để nối chuỗi, không cần cả danh mục cũ.
//!
//! Cơ chế này phát hiện quay lại bản cũ và rẽ nhánh **so với mốc máy đã thấy**.
//! Máy mới không có mốc nhận [`Trust::FirstSeen`]; lớp gọi phải chặn thao tác
//! phá hủy tới khi có mốc từ máy tin cậy khác (H6, B-S1).

use std::collections::HashSet;

use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::codec::{Reader, Writer};
use crate::file::{EncryptedDigest, FileContext};
use crate::grant::{DeviceIdentity, DevicePublicKeys, SIGNATURE_LEN};
use crate::keys::{MAX_SEALED_METADATA_LEN, WRAPPED_KEY_LEN};
use crate::{DeviceId, Error, FileId, Scope};

pub const MAX_ENTRIES: usize = 100_000;
/// Trần cả danh mục: đủ cho [`MAX_ENTRIES`] mục có siêu dữ liệu cỡ thường.
pub const MAX_MANIFEST_LEN: usize = 128 * 1024 * 1024;
pub const HEAD_LEN: usize = 8 + Scope::ENCODED_LEN + 8 * 4 + 32 + 16 + 4 + 32;

const HEAD_MAGIC: [u8; 4] = *b"DVMF";
pub(crate) const ANCHOR_LEN: usize = 8 + Scope::ENCODED_LEN + 8 * 3 + 32;
const ANCHOR_MAGIC: [u8; 4] = *b"DVAN";
/// Ed25519. Mã 2 dành cho chữ ký lai Ed25519 + ML-DSA-65.
const SUITE: u16 = 1;
const SIGN_LABEL: &[u8] = b"duetvault/manifest/v1/sign\0";
const HEAD_LABEL: &[u8] = b"duetvault/manifest/v1/head\0";
const ENTRIES_LABEL: &[u8] = b"duetvault/manifest/v1/entries\0";
const MIN_ENTRY_LEN: usize = FileContext::ENCODED_LEN + 8 + 32 + WRAPPED_KEY_LEN + 4;

type Hash = [u8; 32];

/// Một đối tượng mã hóa trong danh mục.
#[derive(Clone, PartialEq, Eq)]
pub struct Entry {
    pub file: FileContext,
    pub digest: EncryptedDigest,
    /// Từ [`ContainerKey::wrap_file_key`](crate::keys::ContainerKey::wrap_file_key).
    pub wrapped_key: Vec<u8>,
    /// Từ [`MetadataKey::seal`](crate::keys::MetadataKey::seal); rỗng khi không có.
    pub sealed_metadata: Vec<u8>,
}

impl std::fmt::Debug for Entry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Entry { .. }")
    }
}
impl Entry {
    /// Bản mã vừa tải có đúng là đối tượng này không.
    #[must_use]
    pub fn matches(&self, digest: &EncryptedDigest) -> bool {
        self.digest == *digest
    }

    fn encode(&self, out: &mut Writer) -> Result<(), Error> {
        if self.wrapped_key.len() != WRAPPED_KEY_LEN {
            return Err(Error::Malformed);
        }
        if self.sealed_metadata.len() > MAX_SEALED_METADATA_LEN {
            return Err(Error::LimitExceeded);
        }
        let len = u32::try_from(self.sealed_metadata.len()).map_err(|_| Error::LimitExceeded)?;
        self.file.encode(out);
        out.u64(self.digest.encrypted_len)
            .bytes(&self.digest.encrypted_sha256)
            .bytes(&self.wrapped_key)
            .u32(len)
            .bytes(&self.sealed_metadata);
        Ok(())
    }

    fn decode(input: &mut Reader<'_>) -> Result<Self, Error> {
        let file = FileContext::decode(input)?;
        let digest = EncryptedDigest {
            encrypted_len: input.u64()?,
            encrypted_sha256: input.array()?,
        };
        let wrapped_key = input.take(WRAPPED_KEY_LEN)?.to_vec();
        let len = input.u32()? as usize;
        if len > MAX_SEALED_METADATA_LEN {
            return Err(Error::LimitExceeded);
        }
        Ok(Self {
            file,
            digest,
            wrapped_key,
            sealed_metadata: input.take(len)?.to_vec(),
        })
    }
}

/// Phần đầu. `scope.epoch()` là epoch hiện hành; mục cũ được giữ epoch cũ.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Head {
    pub scope: Scope,
    pub sequence: u64,
    pub policy_version: u64,
    pub membership_version: u64,
    /// Giây Unix theo máy ký; chỉ để hiển thị, không dùng để quyết định.
    pub created_at: u64,
    pub previous: Hash,
    pub signer: DeviceId,
    entry_count: u32,
    entries_hash: Hash,
}

impl Head {
    fn encode(&self) -> Vec<u8> {
        let mut out = Writer::begin(HEAD_MAGIC, SUITE);
        self.scope.encode(&mut out);
        out.u64(self.sequence)
            .u64(self.policy_version)
            .u64(self.membership_version)
            .u64(self.created_at)
            .bytes(&self.previous)
            .bytes(self.signer.as_bytes())
            .u32(self.entry_count)
            .bytes(&self.entries_hash);
        out.finish()
    }

    fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let mut input = Reader::new(bytes);
        if input.begin(HEAD_MAGIC)? != SUITE {
            return Err(Error::UnsupportedSuite);
        }
        let head = Self {
            scope: Scope::decode(&mut input)?,
            sequence: input.u64()?,
            policy_version: input.u64()?,
            membership_version: input.u64()?,
            created_at: input.u64()?,
            previous: input.array()?,
            signer: DeviceId::new(input.array()?)?,
            entry_count: input.u32()?,
            entries_hash: input.array()?,
        };
        input.end()?;
        // Bản đầu tiên và chỉ bản đầu tiên không có bản trước.
        if head.sequence == 0 || (head.sequence == 1) != (head.previous == [0; 32]) {
            return Err(Error::Malformed);
        }
        if head.entry_count as usize > MAX_ENTRIES {
            return Err(Error::LimitExceeded);
        }
        Ok(head)
    }
}

/// Phần đầu đã kiểm chữ ký; chỉ [`SignedHead::verify`] tạo ra.
///
/// Đây là **đề nghị** của một thiết bị, không phải bằng chứng server đã nhận.
/// Hai phần đầu khác nhau cùng số thứ tự là chuyện thường: ký lại sau khi ghi
/// lỗi, hoặc hai người sửa cùng lúc. Không dùng chúng để đóng băng space (B5);
/// việc đó cần hai biên nhận commit do server ký.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedHead {
    head: Head,
    hash: Hash,
}

impl SignedHead {
    /// `authorize` trả khóa công khai đã đối chiếu của người ký, **nếu** người
    /// đó có quyền ghi theo trạng thái thành viên mà lớp gọi **tự biết là đúng**.
    ///
    /// Lúc `authorize` chạy, chữ ký chưa được kiểm: mọi trường của phần đầu là
    /// lời tự khai. Không được lấy epoch, policy hay membership trong đó làm căn
    /// cứ cấp quyền; chỉ dùng để so với trạng thái đã biết, lệch thì trả `None`.
    ///
    /// # Errors
    /// [`Error::UnauthorizedSigner`] hoặc [`Error::Authentication`].
    pub fn verify<'k>(
        bytes: &[u8],
        authorize: impl FnOnce(&Head) -> Option<&'k DevicePublicKeys>,
    ) -> Result<Self, Error> {
        let (raw, signature) = bytes.split_at_checked(HEAD_LEN).ok_or(Error::Malformed)?;
        let signature = signature.try_into().map_err(|_| Error::Malformed)?;
        let head = Head::decode(raw)?;
        let signer = authorize(&head)
            .filter(|keys| keys.device() == head.signer)
            .ok_or(Error::UnauthorizedSigner)?;
        signer.verify(SIGN_LABEL, raw, signature)?;
        Ok(Self {
            hash: hash(HEAD_LABEL, raw),
            head,
        })
    }

    #[must_use]
    pub const fn head(&self) -> &Head {
        &self.head
    }

    #[must_use]
    pub const fn hash(&self) -> Hash {
        self.hash
    }
}

/// Mốc cao nhất máy đã thấy. Phải lưu bền ở nơi server không sửa được.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Anchor {
    scope: Scope,
    sequence: u64,
    policy_version: u64,
    membership_version: u64,
    head_hash: Hash,
}

impl Anchor {
    #[must_use]
    pub const fn sequence(&self) -> u64 {
        self.sequence
    }

    #[must_use]
    pub const fn head_hash(&self) -> Hash {
        self.head_hash
    }

    #[must_use]
    pub const fn scope(&self) -> Scope {
        self.scope
    }

    fn at(signed: &SignedHead) -> Self {
        Self {
            scope: signed.head.scope,
            sequence: signed.head.sequence,
            policy_version: signed.head.policy_version,
            membership_version: signed.head.membership_version,
            head_hash: signed.hash,
        }
    }

    /// Tiến mốc đúng một bước, hoặc giữ nguyên khi gặp lại chính bản đó.
    ///
    /// # Errors
    /// [`Error::RolledBack`], [`Error::Forked`], [`Error::MissingLinks`] hoặc
    /// [`Error::ContextMismatch`].
    pub fn advance(&self, next: &SignedHead) -> Result<Self, Error> {
        let head = &next.head;
        if !self.scope.same_container(&head.scope) {
            return Err(Error::ContextMismatch);
        }
        if head.sequence < self.sequence {
            return Err(Error::RolledBack);
        }
        if head.sequence == self.sequence {
            return if next.hash == self.head_hash {
                Ok(*self)
            } else {
                Err(Error::Forked)
            };
        }
        if head.sequence - self.sequence > 1 {
            return Err(Error::MissingLinks);
        }
        if head.previous != self.head_hash {
            return Err(Error::Forked);
        }
        if head.scope.epoch() < self.scope.epoch()
            || head.policy_version < self.policy_version
            || head.membership_version < self.membership_version
        {
            return Err(Error::RolledBack);
        }
        Ok(Self::at(next))
    }

    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Writer::begin(ANCHOR_MAGIC, SUITE);
        self.scope.encode(&mut out);
        out.u64(self.sequence)
            .u64(self.policy_version)
            .u64(self.membership_version)
            .bytes(&self.head_hash);
        out.finish()
    }

    /// # Errors
    /// [`Error::Malformed`]. Mốc hỏng phải coi như mất mốc, không phải bắt đầu lại.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        let mut input = Reader::new(bytes);
        if input.begin(ANCHOR_MAGIC)? != SUITE {
            return Err(Error::UnsupportedSuite);
        }
        let anchor = Self {
            scope: Scope::decode(&mut input)?,
            sequence: input.u64()?,
            policy_version: input.u64()?,
            membership_version: input.u64()?,
            head_hash: input.array()?,
        };
        input.end()?;
        if anchor.sequence == 0 {
            return Err(Error::Malformed);
        }
        Ok(anchor)
    }
}

/// Danh mục được tin tới mức nào.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Trust {
    /// Nối liền từ mốc máy đã lưu.
    Anchored,
    /// Chữ ký đúng nhưng chưa có mốc: có thể là bản cũ. Chỉ xem.
    FirstSeen,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Manifest {
    signed: SignedHead,
    entries: Vec<Entry>,
}

/// Thứ thay đổi giữa hai bản danh mục.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Change {
    pub scope: Scope,
    pub policy_version: u64,
    pub membership_version: u64,
    pub created_at: u64,
}

impl Manifest {
    /// Ký bản kế tiếp sau `anchor`, hoặc bản đầu tiên khi không có mốc.
    ///
    /// # Errors
    /// [`Error::Malformed`] khi trùng tệp hoặc mục không hợp lệ;
    /// [`Error::RolledBack`] khi epoch, policy hay membership lùi.
    pub fn sign(
        signer: &DeviceIdentity,
        anchor: Option<&Anchor>,
        change: Change,
        mut entries: Vec<Entry>,
    ) -> Result<Vec<u8>, Error> {
        entries.sort_by_key(|entry| entry.file.file);
        check_entries(&change.scope, &entries)?;
        let mut body = Writer::default();
        for entry in &entries {
            entry.encode(&mut body)?;
        }
        let body = body.finish();
        if HEAD_LEN + SIGNATURE_LEN + body.len() > MAX_MANIFEST_LEN {
            return Err(Error::LimitExceeded);
        }
        let head = Head {
            scope: change.scope,
            sequence: match anchor {
                Some(anchor) => anchor.sequence.checked_add(1).ok_or(Error::LimitExceeded)?,
                None => 1,
            },
            policy_version: change.policy_version,
            membership_version: change.membership_version,
            created_at: change.created_at,
            previous: anchor.map_or([0; 32], Anchor::head_hash),
            signer: signer.public().device(),
            entry_count: u32::try_from(entries.len()).map_err(|_| Error::LimitExceeded)?,
            entries_hash: hash(ENTRIES_LABEL, &body),
        };
        let raw = head.encode();
        if let Some(anchor) = anchor {
            anchor.advance(&SignedHead {
                hash: hash(HEAD_LABEL, &raw),
                head,
            })?;
        }
        let signature = signer.sign(SIGN_LABEL, &raw);
        Ok([raw.as_slice(), &signature, &body].concat())
    }

    /// Phần đầu kèm chữ ký, để lưu làm mắt xích.
    #[must_use]
    pub fn head_bytes(signed_manifest: &[u8]) -> Option<&[u8]> {
        signed_manifest.get(..HEAD_LEN + SIGNATURE_LEN)
    }

    /// Kiểm chữ ký, nội dung và chuỗi từ `anchor`. `links` là các phần đầu nằm
    /// giữa mốc và bản này, theo thứ tự tăng dần; không có mốc thì phải rỗng, vì
    /// không có gì để nối chúng vào.
    ///
    /// Epoch của `container` là mốc tối thiểu độc lập do lớp gọi cung cấp.
    /// Không dùng phần đầu vừa nhận để tạo mốc. Trả mốc mới; lớp gọi phải
    /// lưu bền mốc đó trước khi dùng danh mục.
    ///
    /// # Errors
    /// Xem [`SignedHead::verify`] và [`Anchor::advance`];
    /// [`Error::ContextMismatch`] khi có `links` mà không có mốc;
    /// [`Error::LimitExceeded`] khi vượt [`MAX_MANIFEST_LEN`].
    pub fn open<'k>(
        bytes: &[u8],
        container: &Scope,
        anchor: Option<&Anchor>,
        links: &[SignedHead],
        authorize: impl FnOnce(&Head) -> Option<&'k DevicePublicKeys>,
    ) -> Result<(Self, Anchor, Trust), Error> {
        if bytes.len() > MAX_MANIFEST_LEN {
            return Err(Error::LimitExceeded);
        }
        let (signed, body) = bytes
            .split_at_checked(HEAD_LEN + SIGNATURE_LEN)
            .ok_or(Error::Malformed)?;
        let signed = SignedHead::verify(signed, authorize)?;
        let head = &signed.head;
        if !head.scope.same_container(container) {
            return Err(Error::ContextMismatch);
        }
        // The caller supplies its independently trusted scope floor. An old
        // signed head remains valid cryptographically, but may not go below
        // that epoch, even on a newly provisioned (FirstSeen) device.
        if head.scope.epoch() < container.epoch() {
            return Err(Error::RolledBack);
        }
        let (next, trust) = match anchor {
            Some(anchor) => {
                let mut current = *anchor;
                for link in links {
                    current = current.advance(link)?;
                }
                (current.advance(&signed)?, Trust::Anchored)
            }
            None if !links.is_empty() => return Err(Error::ContextMismatch),
            None => (Anchor::at(&signed), Trust::FirstSeen),
        };
        if !bool::from(hash(ENTRIES_LABEL, body).ct_eq(&head.entries_hash)) {
            return Err(Error::Authentication);
        }
        let count = head.entry_count as usize;
        let mut input = Reader::new(body);
        // Cấp phát theo số byte có thật, không theo con số khai báo.
        let mut entries = Vec::with_capacity(count.min(body.len() / MIN_ENTRY_LEN));
        for _ in 0..count {
            entries.push(Entry::decode(&mut input)?);
        }
        input.end()?;
        check_entries(&head.scope, &entries)?;
        Ok((Self { signed, entries }, next, trust))
    }

    #[must_use]
    pub const fn head(&self) -> &Head {
        &self.signed.head
    }

    /// Mốc của chính bản này, để so với mốc đang giữ trước khi ghi đè. Tự nó không
    /// chứng minh đây là bản mới nhất.
    #[must_use]
    pub fn anchor(&self) -> Anchor {
        Anchor::at(&self.signed)
    }

    #[must_use]
    pub fn entries(&self) -> &[Entry] {
        &self.entries
    }

    #[must_use]
    pub fn find(&self, file: &FileId) -> Option<&Entry> {
        self.entries
            .binary_search_by_key(file, |entry| entry.file.file)
            .ok()
            .map(|index| &self.entries[index])
    }

    /// Tệp có trong danh mục mà kho lưu trữ không trả về. Kho giấu tệp thì ID
    /// của nó nằm ở đây.
    #[must_use]
    pub fn missing_from(&self, stored: &HashSet<FileId>) -> Vec<FileId> {
        self.entries
            .iter()
            .map(|entry| entry.file.file)
            .filter(|file| !stored.contains(file))
            .collect()
    }
}

/// Mục tăng dần, không trùng, cùng két/space và không ở epoch tương lai.
fn check_entries(scope: &Scope, entries: &[Entry]) -> Result<(), Error> {
    if entries.len() > MAX_ENTRIES {
        return Err(Error::LimitExceeded);
    }
    let ordered = entries
        .windows(2)
        .all(|pair| pair[0].file.file < pair[1].file.file);
    let scoped = entries.iter().all(|entry| {
        entry.file.scope.same_container(scope) && entry.file.scope.epoch() <= scope.epoch()
    });
    if ordered && scoped {
        Ok(())
    } else {
        Err(Error::Malformed)
    }
}

fn hash(label: &[u8], bytes: &[u8]) -> Hash {
    Sha256::new()
        .chain_update(label)
        .chain_update(bytes)
        .finalize()
        .into()
}

#[cfg(test)]
#[test]
fn seeded_unsigned_manifest_fields_roundtrip() {
    // Exercise structural fields directly, rather than expecting a corrupted
    // signature or body hash to reach the entry decoder.
    use crate::{ContainerId, ContainerKind, parser_cases};
    let scope = Scope::new(ContainerKind::Space, ContainerId::new([9; 16]).unwrap(), 1).unwrap();
    let signer = DeviceId::new([3; 16]).unwrap();
    let head = Head {
        scope,
        sequence: 1,
        policy_version: 1,
        membership_version: 1,
        created_at: 20,
        previous: [0; 32],
        signer,
        entry_count: 1,
        entries_hash: [5; 32],
    };
    let encoded = head.encode();
    parser_cases::exercise(&encoded, |candidate| {
        if let Ok(parsed) = Head::decode(candidate) {
            assert_eq!(parsed.encode(), candidate);
        }
    });
    let entry = Entry {
        file: FileContext {
            scope,
            file: FileId::new([4; 16]).unwrap(),
            object_version: 1,
            kind: crate::file::ContentKind::Original,
        },
        digest: EncryptedDigest {
            encrypted_len: 912,
            encrypted_sha256: [5; 32],
        },
        wrapped_key: vec![6; WRAPPED_KEY_LEN],
        sealed_metadata: vec![7; 256],
    };
    let mut writer = Writer::default();
    entry.encode(&mut writer).unwrap();
    let encoded = writer.finish();
    parser_cases::exercise(&encoded, |candidate| {
        let mut reader = Reader::new(candidate);
        if let Ok(parsed) = Entry::decode(&mut reader)
            && reader.end().is_ok()
        {
            let mut writer = Writer::default();
            parsed.encode(&mut writer).unwrap();
            assert_eq!(writer.finish(), candidate);
        }
    });
}

// Design-only receipt model. Nothing here is built for production.
#[cfg(test)]
#[path = "manifest_receipt_probe.rs"]
mod receipt_probe;
