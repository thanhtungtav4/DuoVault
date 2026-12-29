//! Candidate ciphertext transformation for synthetic personal-vault evidence.
//! This does not authorize or publish a rotation, change credentials, or erase
//! the previous generation. The caller must hold a trusted source snapshot,
//! stage the output and verify it after durable storage before publication.

use std::cell::RefCell;
use std::cmp::Ordering;
use std::io::Write;

use super::{
    ChunkSize, ContentSuite, EncryptedDigest, EncryptedFile, FileContext, FileEncryptor, ReadAt,
};
use crate::keys::FileKey;
use crate::{ContainerKind, Error};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

/// Context and encoding of a new object in the next vault epoch.
pub struct RotationDestination {
    pub context: FileContext,
    pub suite: ContentSuite,
    pub chunk: ChunkSize,
}

/// Newly generated DEK and digest of staged ciphertext, not yet durable.
/// Wrap the key using the fresh epoch key, never the old one, and authenticate
/// the actual stored ciphertext before publishing.
pub struct StagedCiphertext<W> {
    pub digest: EncryptedDigest,
    pub writer: W,
    pub key: FileKey,
}

struct Position {
    offset: u64,
    hash: Sha256,
}

// Hash exactly the same ciphertext bytes the AEAD reader authenticates.
// A separate digest pass could see different bytes from a mutable source.
// This path reads the header and every chunk once in order.
struct Sequential<R> {
    source: R,
    expected: EncryptedDigest,
    position: RefCell<Position>,
}

impl<R: ReadAt> Sequential<R> {
    fn new(source: R, expected: EncryptedDigest) -> Result<Self, Error> {
        if source.len()? != expected.encrypted_len {
            return Err(Error::LengthMismatch);
        }
        Ok(Self {
            source,
            expected,
            position: RefCell::new(Position {
                offset: 0,
                hash: Sha256::new(),
            }),
        })
    }

    fn verify(&self) -> Result<(), Error> {
        let position = self.position.try_borrow().map_err(|_| Error::Io)?;
        if position.offset != self.expected.encrypted_len
            || self.source.len()? != self.expected.encrypted_len
        {
            return Err(Error::LengthMismatch);
        }
        if !bool::from(
            position
                .hash
                .clone()
                .finalize()
                .ct_eq(&self.expected.encrypted_sha256),
        ) {
            return Err(Error::Authentication);
        }
        Ok(())
    }
}

impl<R: ReadAt> ReadAt for Sequential<R> {
    fn len(&self) -> Result<u64, Error> {
        self.source.len()
    }

    fn read_exact_at(&self, offset: u64, out: &mut [u8]) -> Result<(), Error> {
        let mut position = self.position.try_borrow_mut().map_err(|_| Error::Io)?;
        let end = offset
            .checked_add(out.len() as u64)
            .ok_or(Error::LimitExceeded)?;
        if position.offset != offset || end > self.expected.encrypted_len {
            return Err(Error::LengthMismatch);
        }
        self.source.read_exact_at(offset, out)?;
        position.hash.update(&*out);
        position.offset = end;
        Ok(())
    }
}

fn validate(source: &FileContext, target: &FileContext) -> Result<(), Error> {
    if source.scope.kind() != ContainerKind::Vault
        || !source.scope.same_container(&target.scope)
        || source.scope.epoch().checked_add(1) != Some(target.scope.epoch())
        || source.file == target.file
        || source.kind != target.kind
        || target.object_version != 1
    {
        return Err(Error::ContextMismatch);
    }
    Ok(())
}

/// Verify both the entire AEAD object (including canonical padding) and
/// exact digest over the same sequential ciphertext reads.
///
/// # Errors
/// Wrong digest, key or context, malformed/truncated data or source failure.
pub fn verify_exact<R: ReadAt>(
    source: R,
    expected: EncryptedDigest,
    context: &FileContext,
    key: &FileKey,
) -> Result<(), Error> {
    let sequential = Sequential::new(source, expected)?;
    let mut opened = EncryptedFile::open(sequential, key, context)?;
    opened.verify_all()?;
    opened.source.verify()
}

/// Reencrypt a complete authenticated source into a new object of the next
/// personal-vault epoch, generating a fresh independent DEK internally.
/// Plaintext stays in bounded zeroizing reader/encryptor buffers; the writer
/// receives only ciphertext. On error, discard staged output and retain the
/// entire old generation.
///
/// The pinned source digest is mandatory, independently of AEAD: even
/// authenticated ciphertext under an exposed old DEK must match the exact
/// object committed in the trusted original manifest.
///
/// # Errors
/// Invalid next scope/ID/kind/version, wrong digest/key/context, malformed,
/// truncated or noncanonical source, random source or I/O failure.
pub fn reencrypt<R: ReadAt, W: Write>(
    source: R,
    expected: EncryptedDigest,
    old_context: &FileContext,
    old_key: &FileKey,
    destination: &RotationDestination,
    output: W,
) -> Result<StagedCiphertext<W>, Error> {
    validate(old_context, &destination.context)?;
    let sequential = Sequential::new(source, expected)?;
    let mut old = EncryptedFile::open(sequential, old_key, old_context)?;
    let layout = *old.layout();
    let (mut encryptor, key) = FileEncryptor::create(
        destination.context,
        destination.suite,
        destination.chunk,
        layout.content_len(),
        output,
    )?;
    let (pad_chunk, pad_at) = layout.locate(layout.content_len());
    for index in 0..layout.chunks {
        old.load(index)?;
        // Chunk zero starts with the authenticated u64 content length.
        let start = if index == 0 { 8 } else { 0 };
        let end = match index.cmp(&pad_chunk) {
            Ordering::Less => old.buffer.len(),
            Ordering::Equal => pad_at,
            Ordering::Greater => 0,
        };
        let content = old.buffer.get(start..end).ok_or(Error::Malformed)?;
        if old.buffer[end..].iter().any(|byte| *byte != 0) {
            return Err(Error::Malformed);
        }
        encryptor.write(content)?;
    }
    old.source.verify()?;
    let (digest, writer) = encryptor.finish()?;
    Ok(StagedCiphertext {
        digest,
        writer,
        key,
    })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;
    use crate::file::{ContentKind, Layout};
    use crate::keys::ContainerKey;
    use crate::{ContainerId, FileId, Scope};
    use serde_json::Value;
    use std::cell::Cell;
    use zeroize::Zeroizing;

    fn bytes(value: &Value) -> Vec<u8> {
        let text = value.as_str().unwrap();
        (0..text.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
            .collect()
    }

    fn context(vault: ContainerId, epoch: u64, file: FileId) -> FileContext {
        FileContext {
            scope: Scope::new(ContainerKind::Vault, vault, epoch).unwrap(),
            file,
            object_version: 1,
            kind: ContentKind::Original,
        }
    }

    fn destination(context: FileContext) -> RotationDestination {
        RotationDestination {
            context,
            suite: ContentSuite::XChaCha20Poly1305,
            chunk: ChunkSize::KiB128,
        }
    }

    fn digest(ciphertext: &[u8]) -> EncryptedDigest {
        EncryptedDigest {
            encrypted_len: ciphertext.len() as u64,
            encrypted_sha256: Sha256::digest(ciphertext).into(),
        }
    }

    fn read_content(ciphertext: &[u8], key: &FileKey, context: &FileContext, expected: &[u8]) {
        let mut opened = EncryptedFile::open(ciphertext, key, context).unwrap();
        opened.verify_all().unwrap();
        assert_eq!(opened.layout().content_len(), expected.len() as u64);
        let mut plain = Zeroizing::new(vec![0; expected.len()]);
        assert_eq!(opened.read_at(0, &mut plain).unwrap(), expected.len());
        assert_eq!(plain.as_slice(), expected);
    }

    // An independent fixture that proves new-epoch ciphertext and key wrappers
    // decode without relying on the runtime reencrypt implementation.
    #[test]
    fn python_rotation_vector_and_runtime_transform_match_content() {
        let value: Value =
            serde_json::from_str(include_str!("../../../test-vectors/vault-rotation-v1.json"))
                .unwrap();
        let vault = ContainerId::new(bytes(&value["vault_id"]).try_into().unwrap()).unwrap();
        let generations = value["generations"].as_array().unwrap();
        assert_eq!(generations.len(), 2);
        let make_context = |generation: &Value| {
            context(
                vault,
                generation["epoch"].as_u64().unwrap(),
                FileId::new(bytes(&generation["file_id"]).try_into().unwrap()).unwrap(),
            )
        };
        let old = make_context(&generations[0]);
        let new = make_context(&generations[1]);
        let content = bytes(&value["content"]);
        let meta = bytes(&value["metadata"]);
        let mut ciphertexts = Vec::new();
        let mut keys = Vec::new();
        let mut vmks = Vec::new();
        for (generation, file) in generations.iter().zip([old, new]) {
            let ciphertext = bytes(&generation["ciphertext"]);
            let d = digest(&ciphertext);
            assert_eq!(
                d.encrypted_len,
                generation["encrypted_len"].as_u64().unwrap()
            );
            assert_eq!(
                d.encrypted_sha256.as_slice(),
                bytes(&generation["encrypted_sha256"])
            );
            let vmk = ContainerKey::from_slice(file.scope, &bytes(&generation["vmk"])).unwrap();
            let key = vmk
                .unwrap_file_key(&bytes(&generation["wrapped_file_key"]), &file)
                .unwrap();
            assert_eq!(key.expose().as_slice(), bytes(&generation["dek"]));
            let metadata = vmk
                .unwrap_metadata_key(&bytes(&generation["wrapped_metadata_key"]))
                .unwrap();
            assert_eq!(
                metadata
                    .open(&file, &bytes(&generation["sealed_metadata"]))
                    .unwrap()
                    .as_slice(),
                meta
            );
            read_content(&ciphertext, &key, &file, &content);
            ciphertexts.push(ciphertext);
            keys.push(key);
            vmks.push(vmk);
        }
        assert!(
            vmks[0]
                .unwrap_file_key(&bytes(&generations[1]["wrapped_file_key"]), &new)
                .is_err()
        );
        assert!(EncryptedFile::open(ciphertexts[1].as_slice(), &keys[0], &new).is_err());
        assert!(EncryptedFile::open(ciphertexts[0].as_slice(), &keys[1], &new).is_err());
        let actual = reencrypt(
            ciphertexts[0].as_slice(),
            digest(&ciphertexts[0]),
            &old,
            &keys[0],
            &destination(new),
            Vec::new(),
        )
        .unwrap();
        assert_eq!(actual.digest, digest(&actual.writer));
        assert_ne!(actual.key.expose(), keys[0].expose());
        read_content(&actual.writer, &actual.key, &new, &content);
        assert!(EncryptedFile::open(actual.writer.as_slice(), &keys[0], &new).is_err());
    }

    // Independently reject any source reread even when the bytes would match.
    struct Once<'a> {
        bytes: &'a [u8],
        offset: Cell<u64>,
    }
    impl ReadAt for Once<'_> {
        fn len(&self) -> Result<u64, Error> {
            Ok(self.bytes.len() as u64)
        }
        fn read_exact_at(&self, offset: u64, out: &mut [u8]) -> Result<(), Error> {
            assert_eq!(offset, self.offset.get());
            self.bytes.read_exact_at(offset, out)?;
            self.offset.set(offset + out.len() as u64);
            Ok(())
        }
    }

    #[test]
    fn rotates_all_lengths_without_source_rereads() {
        let vault = ContainerId::new([1; 16]).unwrap();
        let old = context(vault, 1, FileId::new([2; 16]).unwrap());
        let new = context(vault, 2, FileId::new([3; 16]).unwrap());
        for length in [0usize, 1, 65_528, 65_529, 200_000] {
            let content = vec![33; length];
            let (mut encryptor, old_key) = FileEncryptor::create(
                old,
                ContentSuite::Aes256Gcm,
                ChunkSize::KiB64,
                length as u64,
                Vec::new(),
            )
            .unwrap();
            encryptor.write(&content).unwrap();
            let (d, ciphertext) = encryptor.finish().unwrap();
            let source = Once {
                bytes: &ciphertext,
                offset: Cell::new(0),
            };
            let actual =
                reencrypt(source, d, &old, &old_key, &destination(new), Vec::new()).unwrap();
            assert_eq!(actual.digest, digest(&actual.writer));
            assert_eq!(
                actual.digest.encrypted_len,
                Layout::new(length as u64, ChunkSize::KiB128)
                    .unwrap()
                    .encrypted_len(),
            );
            assert_ne!(actual.key.expose(), old_key.expose());
            read_content(&actual.writer, &actual.key, &new, &content);
        }
    }

    #[test]
    fn rejects_wrong_digest_context_key_truncation_and_final_chunk() {
        let vault = ContainerId::new([1; 16]).unwrap();
        let old = context(vault, 5, FileId::new([2; 16]).unwrap());
        let new = context(vault, 6, FileId::new([3; 16]).unwrap());
        let target = destination(new);
        let content = vec![7; 200_000];
        let (mut encryptor, key) = FileEncryptor::create(
            old,
            ContentSuite::XChaCha20Poly1305,
            ChunkSize::KiB64,
            content.len() as u64,
            Vec::new(),
        )
        .unwrap();
        encryptor.write(&content).unwrap();
        let (d, ciphertext) = encryptor.finish().unwrap();
        let run = |source: &[u8], expected, old_key: &FileKey, dest: &RotationDestination| {
            reencrypt(source, expected, &old, old_key, dest, Vec::new()).err()
        };
        let mut wrong = d;
        wrong.encrypted_sha256[0] ^= 1;
        assert_eq!(
            run(&ciphertext, wrong, &key, &target),
            Some(Error::Authentication)
        );
        assert!(run(&ciphertext[..ciphertext.len() - 1], d, &key, &target).is_some());
        assert!(run(&ciphertext, d, &FileKey::fixed([5; 32]), &target).is_some());
        let mut changed = ciphertext.clone();
        *changed.last_mut().unwrap() ^= 1;
        assert!(run(&changed, digest(&changed), &key, &target).is_some());
        for wrong in [
            old,
            FileContext {
                file: old.file,
                ..new
            },
            FileContext {
                object_version: 2,
                ..new
            },
            FileContext {
                scope: Scope::new(ContainerKind::Vault, vault, 7).unwrap(),
                ..new
            },
            FileContext {
                scope: Scope::new(ContainerKind::Space, vault, 6).unwrap(),
                ..new
            },
            FileContext {
                kind: ContentKind::Thumbnail,
                ..new
            },
        ] {
            assert_eq!(
                run(&ciphertext, d, &key, &destination(wrong)),
                Some(Error::ContextMismatch)
            );
        }
    }
}
