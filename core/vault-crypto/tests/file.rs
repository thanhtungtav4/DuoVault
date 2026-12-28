//! Tính chất của tệp mã hóa qua API công khai.
#![allow(clippy::unwrap_used)]
mod common;

use std::cell::RefCell;

use common::{SUITES, content, encrypt, file_in, scope, space};
use duovault_vault_crypto::file::{
    ChunkSize, ContentKind, ContentSuite, EncryptedFile, FileEncryptor, HEADER_LEN, Layout,
    MAX_CONTENT_LEN, ReadAt, TAG_LEN,
};
use duovault_vault_crypto::{ContainerKind, Error, FileId};
use sha2::{Digest, Sha256};

const CHUNK: usize = 64 * 1024;
const FULL: usize = CHUNK + TAG_LEN;

#[test]
fn round_trips_around_every_chunk_boundary() {
    let context = file_in(space(3), 1);
    for suite in SUITES {
        for len in [
            0,
            1,
            7,
            8,
            1000,
            CHUNK - 9,
            CHUNK - 8,
            CHUNK - 7,
            CHUNK,
            2 * CHUNK - 8,
            2 * CHUNK - 7,
            5 * CHUNK + 123,
        ] {
            let plain = content(len);
            let (bytes, key, digest) = encrypt(context, suite, &plain);
            let layout = Layout::new(len as u64, ChunkSize::KiB64).unwrap();
            assert_eq!(bytes.len() as u64, layout.encrypted_len(), "{len}");
            assert_eq!(digest.encrypted_len, layout.encrypted_len());
            assert_eq!(
                digest.encrypted_sha256,
                <[u8; 32]>::from(Sha256::digest(&bytes))
            );
            let mut file = EncryptedFile::open(bytes.as_slice(), &key, &context).unwrap();
            let mut out = vec![0xAA; len + 5];
            assert_eq!(file.read_at(0, &mut out).unwrap(), len);
            assert_eq!(&out[..len], plain);
            assert!(out[len..].iter().all(|b| *b == 0xAA));
            assert_eq!(file.read_at(len as u64, &mut out).unwrap(), 0);
            assert_eq!(file.read_at(u64::MAX, &mut out).unwrap(), 0);
            file.verify_all().unwrap();
        }
    }
}

struct Recorder<'a> {
    bytes: &'a [u8],
    reads: RefCell<Vec<(u64, u64)>>,
}

impl ReadAt for &Recorder<'_> {
    fn len(&self) -> Result<u64, Error> {
        ReadAt::len(&self.bytes)
    }
    fn read_exact_at(&self, offset: u64, out: &mut [u8]) -> Result<(), Error> {
        self.reads
            .borrow_mut()
            .push((offset, offset + out.len() as u64));
        self.bytes.read_exact_at(offset, out)
    }
}

#[test]
fn seeking_reads_only_the_chunks_it_needs() {
    let context = file_in(space(1), 1);
    let plain = content(20 * CHUNK);
    for suite in SUITES {
        let (bytes, key, _) = encrypt(context, suite, &plain);
        let source = Recorder {
            bytes: &bytes,
            reads: RefCell::default(),
        };
        let mut file = EncryptedFile::open(&source, &key, &context).unwrap();
        for (offset, len) in [
            (15 * CHUNK, 10),
            (CHUNK - 12, 8),
            (4 * CHUNK - 20, CHUNK),
            (20 * CHUNK - 1, 1),
        ] {
            source.reads.borrow_mut().clear();
            let mut out = vec![0; len];
            assert_eq!(file.read_at(offset as u64, &mut out).unwrap(), len);
            assert_eq!(out, plain[offset..offset + len]);
            let (start, end) = file
                .layout()
                .encrypted_range(offset as u64, len as u64)
                .unwrap();
            let reads = source.reads.borrow();
            assert_eq!(reads.first().unwrap().0, start);
            assert_eq!(reads.last().unwrap().1, end);
            assert!(end - start <= ((len / CHUNK + 2) * FULL) as u64);
        }
    }
}

#[test]
fn encrypted_range_rejects_empty_and_out_of_bounds() {
    let layout = Layout::new(100, ChunkSize::KiB64).unwrap();
    for (offset, len) in [(0, 0), (100, 1), (99, 2), (u64::MAX, 1), (1, u64::MAX)] {
        assert_eq!(
            layout.encrypted_range(offset, len),
            Err(Error::LimitExceeded)
        );
    }
    assert_eq!(
        layout.encrypted_range(0, 100).unwrap(),
        (HEADER_LEN as u64, layout.encrypted_len())
    );
    assert!(Layout::new(MAX_CONTENT_LEN, ChunkSize::KiB64).is_ok());
    assert_eq!(
        Layout::new(MAX_CONTENT_LEN + 1, ChunkSize::KiB64),
        Err(Error::LimitExceeded)
    );
}

#[test]
fn open_detects_truncation_and_extension_without_reading_the_tail() {
    let context = file_in(space(1), 1);
    for suite in SUITES {
        let (bytes, key, _) = encrypt(context, suite, &content(4 * CHUNK + 50));
        let mut cuts: Vec<usize> = (0..bytes.len()).step_by(4_999).collect();
        for boundary in (0..5).map(|n| HEADER_LEN + n * FULL) {
            cuts.extend([boundary, boundary + 1, boundary + TAG_LEN]);
            cuts.push(boundary.saturating_sub(1));
        }
        cuts.push(bytes.len() - 1);
        for cut in cuts {
            assert!(
                EncryptedFile::open(&bytes[..cut], &key, &context).is_err(),
                "{suite:?} cut at {cut}"
            );
        }
        for extra in [1, TAG_LEN, FULL] {
            let longer = [&bytes[..], &vec![0; extra]].concat();
            assert!(EncryptedFile::open(longer.as_slice(), &key, &context).is_err());
        }
    }
}

#[test]
fn every_header_byte_is_authenticated() {
    let context = file_in(space(1), 1);
    for suite in SUITES {
        let (bytes, key, _) = encrypt(context, suite, b"fake");
        for position in 0..bytes.len() {
            for bit in [1, 0x80] {
                let mut bad = bytes.clone();
                bad[position] ^= bit;
                assert!(
                    EncryptedFile::open(bad.as_slice(), &key, &context).is_err(),
                    "{suite:?} byte {position}"
                );
            }
        }
    }
}

#[test]
fn moved_or_damaged_chunks_fail_and_leak_nothing() {
    let context = file_in(space(1), 1);
    let plain = content(5 * CHUNK);
    for suite in SUITES {
        let (bytes, key, _) = encrypt(context, suite, &plain);
        let chunk = |n: usize| HEADER_LEN + n * FULL..HEADER_LEN + (n + 1) * FULL;
        let mut swapped = bytes.clone();
        swapped[chunk(1)].copy_from_slice(&bytes[chunk(2)]);
        swapped[chunk(2)].copy_from_slice(&bytes[chunk(1)]);
        let mut damaged = bytes.clone();
        damaged[chunk(2).start + 9] ^= 1;
        for (bad, broken) in [(swapped, 1), (damaged, 2)] {
            // Khúc 0 còn nguyên nên mở được; đọc tới khúc hỏng thì phải lỗi.
            let mut file = EncryptedFile::open(bad.as_slice(), &key, &context).unwrap();
            let mut out = vec![0x55; broken * CHUNK + 10];
            assert_eq!(file.read_at(0, &mut out), Err(Error::Authentication));
            assert!(
                out[..broken * CHUNK - 8].iter().all(|b| *b == 0),
                "bytes written before the failure are wiped"
            );
            assert!(file.verify_all().is_err());
            // Lỗi không để lại khúc hỏng trong bộ nhớ đệm.
            let mut first = [0; 4];
            file.read_at(0, &mut first).unwrap();
            assert_eq!(first, plain[..4]);
        }
    }
}

#[test]
fn chunks_from_another_file_or_key_never_open() {
    let context = file_in(space(1), 1);
    let plain = content(3 * CHUNK);
    let (a, key_a, _) = encrypt(context, ContentSuite::Aes256Gcm, &plain);
    let (b, key_b, _) = encrypt(context, ContentSuite::Aes256Gcm, &plain);
    assert_ne!(a, b);
    assert_eq!(
        EncryptedFile::open(a.as_slice(), &key_b, &context).err(),
        Some(Error::Authentication)
    );
    let mut spliced = a.clone();
    let second = HEADER_LEN + FULL..HEADER_LEN + 2 * FULL;
    spliced[second.clone()].copy_from_slice(&b[second]);
    let mut file = EncryptedFile::open(spliced.as_slice(), &key_a, &context).unwrap();
    assert_eq!(file.verify_all(), Err(Error::Authentication));
}

#[test]
fn a_file_cannot_stand_in_for_another() {
    let context = file_in(space(2), 1);
    let (bytes, key, _) = encrypt(context, ContentSuite::Aes256Gcm, b"fake");
    let mut others = [context; 6];
    others[0].file = FileId::new([2; 16]).unwrap();
    others[1].scope = space(3);
    others[2].scope = scope(ContainerKind::Space, 8, 2);
    others[3].scope = scope(ContainerKind::Vault, 7, 2);
    others[4].object_version = 2;
    others[5].kind = ContentKind::Thumbnail;
    for other in others {
        assert_eq!(
            EncryptedFile::open(bytes.as_slice(), &key, &other).err(),
            Some(Error::ContextMismatch)
        );
    }
}

#[test]
fn writer_enforces_the_declared_length() {
    let context = file_in(space(1), 1);
    let create = |len| {
        FileEncryptor::create(
            context,
            ContentSuite::Aes256Gcm,
            ChunkSize::KiB64,
            len,
            Vec::new(),
        )
        .unwrap()
        .0
    };
    let mut short = create(10);
    short.write(&[0; 9]).unwrap();
    assert_eq!(short.finish().err(), Some(Error::LengthMismatch));

    let mut long = create(10);
    assert_eq!(long.write(&[0; 11]), Err(Error::LengthMismatch));
    // Lỗi là chốt hẳn: không ghi tiếp rồi đóng được một tệp trông hợp lệ.
    assert!(long.write(&[0; 10]).is_err());
    assert!(long.finish().is_err());
}

struct FullDisk(usize);

impl std::io::Write for FullDisk {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        if bytes.len() > self.0 {
            return Err(std::io::ErrorKind::StorageFull.into());
        }
        self.0 -= bytes.len();
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[test]
fn write_errors_are_sticky() {
    let (mut writer, _) = FileEncryptor::create(
        file_in(space(1), 1),
        ContentSuite::Aes256Gcm,
        ChunkSize::KiB64,
        3 * CHUNK as u64,
        FullDisk(HEADER_LEN + FULL),
    )
    .unwrap();
    assert_eq!(writer.write(&vec![0; 3 * CHUNK]), Err(Error::Io));
    assert_eq!(writer.write(&[]), Err(Error::Io));
    assert_eq!(writer.finish().err(), Some(Error::Io));
}

#[test]
fn padding_hides_nearby_lengths() {
    let context = file_in(space(1), 1);
    let sizes: Vec<_> = [100_500, 101_000, 102_000]
        .map(|len| {
            encrypt(context, ContentSuite::Aes256Gcm, &content(len))
                .0
                .len()
        })
        .into();
    assert!(sizes.windows(2).all(|pair| pair[0] == pair[1]), "{sizes:?}");
}
