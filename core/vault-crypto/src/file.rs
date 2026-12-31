//! Tệp mã hóa theo khúc (cấu trúc STREAM của thư viện `aead-stream`).
//!
//! ```text
//! header (143 byte) | khúc 0 | khúc 1 | … | khúc cuối
//! khúc  = bản rõ trong + tag 16 byte
//! trong = độ dài nội dung (u64) | nội dung | byte 0 tới độ dài Padmé
//! ```
//!
//! Độ dài thật nằm trong khúc 0 đã xác thực và phần đệm là chuẩn tắc, nên biết
//! khúc 0 là biết tệp phải dài đúng bao nhiêu byte. [`EncryptedFile::open`] vì
//! vậy phát hiện cắt cụt hay nối thêm mà không phải đọc hết tệp.

pub mod rotation;

use std::io::Write;

use aead_stream::{NewStream, StreamBE32, StreamPrimitive};
use aes_gcm::Aes256Gcm;
use chacha20poly1305::XChaCha20Poly1305;
use hkdf::Hkdf;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::codec::{Reader, Writer};
use crate::keys::FileKey;
use crate::padding::padme;
use crate::{Error, FileId, Scope, random};

pub const HEADER_LEN: usize = 143;
pub const TAG_LEN: usize = 16;
/// Trần nội dung một tệp. Dưới xa giới hạn 2^32 khúc của STREAM.
pub const MAX_CONTENT_LEN: u64 = 1 << 40;

const MAGIC: [u8; 4] = *b"DVFC";
const LENGTH_PREFIX: u64 = 8;
const SALT_LEN: usize = 32;
const PREFIX_FIELD: usize = 19;
const COMMITMENT_LEN: usize = 32;
const KEY_LABEL: &[u8] = b"duetvault/file/v1/key\0";
const CHUNK_LABEL: &[u8] = b"duetvault/file/v1/chunk\0";

/// Thuật toán nội dung (ADR-0006). Máy mã hóa chọn; mọi máy đọc được cả hai.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u16)]
pub enum ContentSuite {
    Aes256Gcm = 1,
    XChaCha20Poly1305 = 2,
}

impl ContentSuite {
    /// Phần nonce ngẫu nhiên; STREAM thêm 4 byte thứ tự và 1 byte cờ cuối.
    const fn nonce_prefix_len(self) -> usize {
        match self {
            Self::Aes256Gcm => 7,
            Self::XChaCha20Poly1305 => 19,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum ContentKind {
    Original = 1,
    Optimized = 2,
    Thumbnail = 3,
}

impl ContentKind {
    pub(crate) const fn from_byte(byte: u8) -> Result<Self, Error> {
        match byte {
            1 => Ok(Self::Original),
            2 => Ok(Self::Optimized),
            3 => Ok(Self::Thumbnail),
            _ => Err(Error::Malformed),
        }
    }

    pub(crate) const fn label(self) -> &'static [u8] {
        match self {
            Self::Original => &[1],
            Self::Optimized => &[2],
            Self::Thumbnail => &[3],
        }
    }
}

/// Kích thước khúc bản rõ, trong khoảng ứng viên 64 KiB–1 MiB; chốt ở G3.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ChunkSize {
    KiB64 = 16,
    KiB128 = 17,
    KiB256 = 18,
    KiB512 = 19,
    MiB1 = 20,
}

impl ChunkSize {
    #[must_use]
    pub const fn bytes(self) -> usize {
        1 << (self as u8)
    }

    const fn from_byte(byte: u8) -> Result<Self, Error> {
        Ok(match byte {
            16 => Self::KiB64,
            17 => Self::KiB128,
            18 => Self::KiB256,
            19 => Self::KiB512,
            20 => Self::MiB1,
            _ => return Err(Error::Malformed),
        })
    }
}

/// Tệp này là gì. Mọi trường nằm trong dữ liệu liên kết của từng khúc.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FileContext {
    pub scope: Scope,
    pub file: FileId,
    pub object_version: u64,
    pub kind: ContentKind,
}

impl FileContext {
    pub(crate) const ENCODED_LEN: usize = Scope::ENCODED_LEN + 16 + 8 + 1;

    pub(crate) fn encode(&self, out: &mut Writer) {
        self.scope.encode(out);
        out.bytes(self.file.as_bytes())
            .u64(self.object_version)
            .u8(self.kind as u8);
    }

    pub(crate) fn decode(input: &mut Reader<'_>) -> Result<Self, Error> {
        Ok(Self {
            scope: Scope::decode(input)?,
            file: FileId::new(input.array()?)?,
            object_version: input.u64()?,
            kind: ContentKind::from_byte(input.u8()?)?,
        })
    }
}

struct Header {
    suite: ContentSuite,
    chunk: ChunkSize,
    context: FileContext,
    salt: [u8; SALT_LEN],
    nonce_prefix: [u8; PREFIX_FIELD],
}

impl Header {
    /// Mọi trường trừ cam kết khóa.
    fn encode_fields(&self) -> Writer {
        let mut out = Writer::begin(MAGIC, self.suite as u16);
        out.u8(self.chunk as u8).u8(0);
        self.context.encode(&mut out);
        out.bytes(&self.salt).bytes(&self.nonce_prefix);
        out
    }

    fn decode(bytes: &[u8; HEADER_LEN]) -> Result<(Self, [u8; COMMITMENT_LEN]), Error> {
        let mut input = Reader::new(bytes);
        let suite = match input.begin(MAGIC)? {
            1 => ContentSuite::Aes256Gcm,
            2 => ContentSuite::XChaCha20Poly1305,
            _ => return Err(Error::UnsupportedSuite),
        };
        let chunk = ChunkSize::from_byte(input.u8()?)?;
        if input.u8()? != 0 {
            return Err(Error::Malformed);
        }
        let header = Self {
            suite,
            chunk,
            context: FileContext::decode(&mut input)?,
            salt: input.array()?,
            nonce_prefix: input.array()?,
        };
        if header.nonce_prefix[suite.nonce_prefix_len()..]
            .iter()
            .any(|byte| *byte != 0)
        {
            return Err(Error::Malformed);
        }
        let commitment = input.array()?;
        input.end()?;
        Ok((header, commitment))
    }

    /// Khóa khúc và cam kết khóa, suy từ khóa tệp và **toàn bộ** header.
    fn derive(&self, key: &FileKey) -> Result<(Stream, [u8; HEADER_LEN]), Error> {
        let fields = self.encode_fields();
        let mut okm = Zeroizing::new([0u8; 32 + COMMITMENT_LEN]);
        Hkdf::<Sha256>::new(Some(&self.salt), key.expose())
            .expand_multi_info(&[KEY_LABEL, fields.as_slice()], okm.as_mut())
            .map_err(|_| Error::LimitExceeded)?;
        let (stream_key, commitment) = okm.split_at(32);
        let mut out = fields;
        out.bytes(commitment);
        let bytes: [u8; HEADER_LEN] = out.finish().try_into().map_err(|_| Error::Malformed)?;
        let prefix = &self.nonce_prefix[..self.suite.nonce_prefix_len()];
        let stream = Stream::new(self.suite, stream_key, prefix, &bytes)?;
        Ok((stream, bytes))
    }
}

enum Cipher {
    Aes(Box<StreamBE32<Aes256Gcm>>),
    XChaCha(Box<StreamBE32<XChaCha20Poly1305>>),
}

struct Stream {
    cipher: Cipher,
    aad: Vec<u8>,
}

impl Stream {
    fn new(
        suite: ContentSuite,
        key: &[u8],
        nonce_prefix: &[u8],
        header: &[u8; HEADER_LEN],
    ) -> Result<Self, Error> {
        macro_rules! stream {
            ($aead:ty) => {
                Box::new(StreamBE32::<$aead>::new(
                    key.try_into().map_err(|_| Error::Malformed)?,
                    nonce_prefix.try_into().map_err(|_| Error::Malformed)?,
                ))
            };
        }
        let cipher = match suite {
            ContentSuite::Aes256Gcm => Cipher::Aes(stream!(Aes256Gcm)),
            ContentSuite::XChaCha20Poly1305 => Cipher::XChaCha(stream!(XChaCha20Poly1305)),
        };
        Ok(Self {
            cipher,
            aad: [CHUNK_LABEL, header].concat(),
        })
    }

    fn seal(&self, index: u32, last: bool, buffer: &mut Vec<u8>) -> Result<(), Error> {
        match &self.cipher {
            Cipher::Aes(s) => s.encrypt_in_place(index, last, &self.aad, buffer),
            Cipher::XChaCha(s) => s.encrypt_in_place(index, last, &self.aad, buffer),
        }
        .map_err(|_| Error::LimitExceeded)
    }

    fn open(&self, index: u32, last: bool, buffer: &mut Vec<u8>) -> Result<(), Error> {
        match &self.cipher {
            Cipher::Aes(s) => s.decrypt_in_place(index, last, &self.aad, buffer),
            Cipher::XChaCha(s) => s.decrypt_in_place(index, last, &self.aad, buffer),
        }
        .map_err(|_| Error::Authentication)
    }
}

/// Vị trí các khúc, suy hoàn toàn từ độ dài nội dung và kích thước khúc.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Layout {
    chunk: ChunkSize,
    content_len: u64,
    inner_len: u64,
    chunks: u32,
}

impl Layout {
    /// # Errors
    /// [`Error::LimitExceeded`] khi vượt [`MAX_CONTENT_LEN`].
    pub fn new(content_len: u64, chunk: ChunkSize) -> Result<Self, Error> {
        if content_len > MAX_CONTENT_LEN {
            return Err(Error::LimitExceeded);
        }
        let inner_len = padme(LENGTH_PREFIX + content_len);
        let chunks = u32::try_from(inner_len.div_ceil(chunk.bytes() as u64))
            .map_err(|_| Error::LimitExceeded)?;
        Ok(Self {
            chunk,
            content_len,
            inner_len,
            chunks,
        })
    }

    #[must_use]
    pub const fn content_len(&self) -> u64 {
        self.content_len
    }

    /// Độ dài toàn bộ tệp mã hóa, tính cả header.
    #[must_use]
    pub const fn encrypted_len(&self) -> u64 {
        HEADER_LEN as u64 + self.inner_len + self.chunks as u64 * TAG_LEN as u64
    }

    const fn is_last(&self, index: u32) -> bool {
        index + 1 == self.chunks
    }

    const fn chunk_plain_len(&self, index: u32) -> usize {
        let size = self.chunk.bytes() as u64;
        let left = self.inner_len - index as u64 * size;
        #[allow(clippy::cast_possible_truncation)] // tối đa 1 MiB
        if left < size {
            left as usize
        } else {
            size as usize
        }
    }

    const fn chunk_offset(&self, index: u32) -> u64 {
        HEADER_LEN as u64 + index as u64 * (self.chunk.bytes() + TAG_LEN) as u64
    }

    /// Khúc chứa một byte nội dung và vị trí của nó trong khúc.
    #[allow(clippy::cast_possible_truncation)] // chunks là u32, dư < 1 MiB
    const fn locate(&self, offset: u64) -> (u32, usize) {
        let position = LENGTH_PREFIX + offset;
        let size = self.chunk.bytes() as u64;
        ((position / size) as u32, (position % size) as usize)
    }

    /// Khoảng byte `[start, end)` của tệp mã hóa cần tải để đọc một đoạn nội
    /// dung, dùng để xin vé/range request.
    ///
    /// # Errors
    /// [`Error::LimitExceeded`] khi đoạn rỗng hoặc vượt cuối nội dung.
    pub fn encrypted_range(&self, offset: u64, len: u64) -> Result<(u64, u64), Error> {
        let end = offset.checked_add(len).ok_or(Error::LimitExceeded)?;
        if len == 0 || end > self.content_len {
            return Err(Error::LimitExceeded);
        }
        let (first, _) = self.locate(offset);
        let (last, _) = self.locate(end - 1);
        let tail = self.chunk_plain_len(last) + TAG_LEN;
        Ok((
            self.chunk_offset(first),
            self.chunk_offset(last) + tail as u64,
        ))
    }
}

/// Thứ cần đưa vào danh mục sau khi ghi xong.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EncryptedDigest {
    pub encrypted_len: u64,
    /// SHA-256 trên **bản mã**, nên không xác nhận được nội dung rõ.
    pub encrypted_sha256: [u8; 32],
}

struct HashingWriter<W> {
    inner: W,
    hash: Sha256,
    written: u64,
}

impl<W: Write> HashingWriter<W> {
    fn put(&mut self, bytes: &[u8]) -> Result<(), Error> {
        self.inner.write_all(bytes).map_err(|_| Error::Io)?;
        self.hash.update(bytes);
        self.written += bytes.len() as u64;
        Ok(())
    }
}

/// Ghi một tệp mã hóa. Bỏ giữa chừng thì tệp dở dang không mở được.
pub struct FileEncryptor<W> {
    out: HashingWriter<W>,
    stream: Stream,
    layout: Layout,
    index: u32,
    content_left: u64,
    // Đủ chỗ cho khúc và tag từ đầu: không cấp phát lại, không để sót bản rõ.
    buffer: Zeroizing<Vec<u8>>,
    failed: bool,
}

impl<W: Write> FileEncryptor<W> {
    /// Sinh khóa tệp mới và ghi header. Không nhận khóa từ ngoài: một khóa tệp
    /// chỉ mã hóa đúng một bản rõ (security-rules §1.6).
    ///
    /// # Errors
    /// [`Error::LimitExceeded`], [`Error::Random`] hoặc [`Error::Io`].
    pub fn create(
        context: FileContext,
        suite: ContentSuite,
        chunk: ChunkSize,
        content_len: u64,
        out: W,
    ) -> Result<(Self, FileKey), Error> {
        let key = FileKey::generate()?;
        let encryptor = Self::with_material(
            context,
            suite,
            chunk,
            content_len,
            out,
            &key,
            random()?,
            random()?,
        )?;
        Ok((encryptor, key))
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn with_material(
        context: FileContext,
        suite: ContentSuite,
        chunk: ChunkSize,
        content_len: u64,
        out: W,
        key: &FileKey,
        salt: [u8; SALT_LEN],
        mut nonce_prefix: [u8; PREFIX_FIELD],
    ) -> Result<Self, Error> {
        let layout = Layout::new(content_len, chunk)?;
        nonce_prefix[suite.nonce_prefix_len()..].fill(0);
        let (stream, header) = Header {
            suite,
            chunk,
            context,
            salt,
            nonce_prefix,
        }
        .derive(key)?;
        let mut out = HashingWriter {
            inner: out,
            hash: Sha256::new(),
            written: 0,
        };
        out.put(&header)?;
        let mut buffer = Zeroizing::new(Vec::with_capacity(chunk.bytes() + TAG_LEN));
        buffer.extend_from_slice(&content_len.to_be_bytes());
        Ok(Self {
            out,
            stream,
            layout,
            index: 0,
            content_left: content_len,
            buffer,
            failed: false,
        })
    }

    /// Thêm nội dung; kích thước mỗi lần tùy ý.
    ///
    /// # Errors
    /// [`Error::LengthMismatch`] khi vượt độ dài đã khai báo, hoặc [`Error::Io`].
    /// Sau lỗi đầu tiên mọi lần gọi tiếp đều lỗi.
    pub fn write(&mut self, content: &[u8]) -> Result<(), Error> {
        self.guarded(|this| {
            this.content_left = this
                .content_left
                .checked_sub(content.len() as u64)
                .ok_or(Error::LengthMismatch)?;
            this.feed(content)
        })
    }

    /// Đệm, đóng khúc cuối và trả độ dài cùng mã băm của bản mã.
    ///
    /// # Errors
    /// [`Error::LengthMismatch`] khi nội dung ngắn hơn đã khai báo, hoặc
    /// [`Error::Io`].
    pub fn finish(mut self) -> Result<(EncryptedDigest, W), Error> {
        self.guarded(|this| {
            if this.content_left != 0 {
                return Err(Error::LengthMismatch);
            }
            let zeros = [0u8; 4096];
            let mut left = this.layout.inner_len - LENGTH_PREFIX - this.layout.content_len;
            while left > 0 {
                #[allow(clippy::cast_possible_truncation)] // tối đa 4096
                let step = left.min(zeros.len() as u64) as usize;
                this.feed(&zeros[..step])?;
                left -= step as u64;
            }
            this.flush_chunk()?;
            this.out.inner.flush().map_err(|_| Error::Io)
        })?;
        debug_assert_eq!(self.index, self.layout.chunks);
        debug_assert_eq!(self.out.written, self.layout.encrypted_len());
        Ok((
            EncryptedDigest {
                encrypted_len: self.out.written,
                encrypted_sha256: self.out.hash.finalize().into(),
            },
            self.out.inner,
        ))
    }

    fn guarded(&mut self, step: impl FnOnce(&mut Self) -> Result<(), Error>) -> Result<(), Error> {
        if self.failed {
            return Err(Error::Io);
        }
        let result = step(self);
        self.failed = result.is_err();
        result
    }

    fn feed(&mut self, mut bytes: &[u8]) -> Result<(), Error> {
        while !bytes.is_empty() {
            // Chỉ đóng khúc khi chắc chắn còn byte sau nó, để cờ cuối đúng.
            if self.buffer.len() == self.layout.chunk.bytes() {
                self.flush_chunk()?;
            }
            let room = self.layout.chunk.bytes() - self.buffer.len();
            let (now, later) = bytes.split_at(room.min(bytes.len()));
            self.buffer.extend_from_slice(now);
            bytes = later;
        }
        Ok(())
    }

    fn flush_chunk(&mut self) -> Result<(), Error> {
        let last = self.layout.is_last(self.index);
        self.stream.seal(self.index, last, &mut self.buffer)?;
        self.out.put(&self.buffer)?;
        self.buffer.clear();
        self.index += 1;
        Ok(())
    }
}

/// Nguồn bản mã đọc được ở vị trí bất kỳ: tệp cục bộ, bộ đệm hay range request.
pub trait ReadAt {
    /// Độ dài do nguồn khai báo; không được tin, chỉ dùng để đối chiếu.
    ///
    /// # Errors
    /// [`Error::Io`].
    fn len(&self) -> Result<u64, Error>;

    /// Đọc đủ `out.len()` byte từ `offset`.
    ///
    /// # Errors
    /// [`Error::Io`] khi không đọc đủ.
    fn read_exact_at(&self, offset: u64, out: &mut [u8]) -> Result<(), Error>;

    /// # Errors
    /// [`Error::Io`].
    fn is_empty(&self) -> Result<bool, Error> {
        self.len().map(|len| len == 0)
    }
}

impl ReadAt for &[u8] {
    fn len(&self) -> Result<u64, Error> {
        Ok(<[u8]>::len(self) as u64)
    }

    fn read_exact_at(&self, offset: u64, out: &mut [u8]) -> Result<(), Error> {
        let source = usize::try_from(offset)
            .ok()
            .and_then(|start| self.get(start..)?.get(..out.len()))
            .ok_or(Error::Io)?;
        out.copy_from_slice(source);
        Ok(())
    }
}

/// Tệp đã mở: header, khóa, khúc 0 và tổng độ dài đều đã xác thực.
pub struct EncryptedFile<R> {
    source: R,
    stream: Stream,
    layout: Layout,
    // Khúc vừa giải mã: đọc tuần tự không giải mã lại cùng một khúc.
    cached: Option<u32>,
    buffer: Zeroizing<Vec<u8>>,
}

impl<R: ReadAt> EncryptedFile<R> {
    /// # Errors
    /// [`Error::ContextMismatch`] khi header ghi tệp khác với `expected`;
    /// [`Error::Authentication`] khi sai khóa, bị sửa, cắt cụt hay nối thêm.
    pub fn open(source: R, key: &FileKey, expected: &FileContext) -> Result<Self, Error> {
        let mut raw = [0; HEADER_LEN];
        let total = source.len()?;
        let body = total
            .checked_sub(HEADER_LEN as u64)
            .ok_or(Error::Malformed)?;
        source.read_exact_at(0, &mut raw)?;
        let (header, commitment) = Header::decode(&raw)?;
        if header.context != *expected {
            return Err(Error::ContextMismatch);
        }
        let (stream, canonical) = header.derive(key)?;
        let derived = &canonical[HEADER_LEN - COMMITMENT_LEN..];
        if !bool::from(derived.ct_eq(&commitment)) {
            return Err(Error::Authentication);
        }

        // Khúc 0 là khúc cuối khi và chỉ khi phần thân vừa trong một khúc.
        let full = (header.chunk.bytes() + TAG_LEN) as u64;
        let first = body.min(full);
        if first < LENGTH_PREFIX + TAG_LEN as u64 {
            return Err(Error::Malformed);
        }
        let mut buffer = Zeroizing::new(Vec::with_capacity(header.chunk.bytes() + TAG_LEN));
        #[allow(clippy::cast_possible_truncation)] // tối đa 1 MiB + 16
        buffer.resize(first as usize, 0);
        source.read_exact_at(HEADER_LEN as u64, &mut buffer)?;
        stream.open(0, body <= full, &mut buffer)?;
        let content_len = Reader::new(&buffer).u64()?;
        let layout = Layout::new(content_len, header.chunk)?;
        if layout.encrypted_len() != total {
            return Err(Error::Authentication);
        }
        Ok(Self {
            source,
            stream,
            layout,
            cached: Some(0),
            buffer,
        })
    }

    #[must_use]
    pub const fn layout(&self) -> &Layout {
        &self.layout
    }

    /// Đọc nội dung từ `offset`, trả số byte đã ghi vào `out`; 0 khi đã hết.
    /// Chỉ trả byte thuộc khúc đã xác thực.
    ///
    /// # Errors
    /// [`Error::Authentication`] hoặc [`Error::Io`]. Phần đã ghi vào `out`
    /// trước lỗi bị xóa.
    pub fn read_at(&mut self, offset: u64, out: &mut [u8]) -> Result<usize, Error> {
        let available = self.layout.content_len.saturating_sub(offset);
        let want = usize::try_from(available)
            .unwrap_or(usize::MAX)
            .min(out.len());
        let mut done = 0;
        while done < want {
            let (index, within) = self.layout.locate(offset + done as u64);
            if let Err(error) = self.load(index) {
                out[..done].fill(0);
                return Err(error);
            }
            let chunk = &self.buffer[within..];
            let step = chunk.len().min(want - done);
            out[done..done + step].copy_from_slice(&chunk[..step]);
            done += step;
        }
        Ok(done)
    }

    /// Đọc và xác thực toàn bộ tệp, gồm cả phần đệm. Dùng khi kiểm bản sao lưu.
    ///
    /// # Errors
    /// Như [`Self::read_at`]; [`Error::Malformed`] khi phần đệm khác 0.
    pub fn verify_all(&mut self) -> Result<(), Error> {
        let (pad_chunk, pad_at) = self.layout.locate(self.layout.content_len);
        for index in 0..self.layout.chunks {
            self.load(index)?;
            let padding = match index.cmp(&pad_chunk) {
                std::cmp::Ordering::Less => &[][..],
                std::cmp::Ordering::Equal => &self.buffer[pad_at..],
                std::cmp::Ordering::Greater => &self.buffer[..],
            };
            if padding.iter().any(|byte| *byte != 0) {
                return Err(Error::Malformed);
            }
        }
        Ok(())
    }

    fn load(&mut self, index: u32) -> Result<(), Error> {
        if self.cached == Some(index) {
            return Ok(());
        }
        self.cached = None;
        self.buffer
            .resize(self.layout.chunk_plain_len(index) + TAG_LEN, 0);
        self.source
            .read_exact_at(self.layout.chunk_offset(index), &mut self.buffer)?;
        self.stream
            .open(index, self.layout.is_last(index), &mut self.buffer)?;
        self.cached = Some(index);
        Ok(())
    }
}

/// Tệp do người **có khóa** cố tình viết sai: AEAD vẫn đúng, chỉ trình đọc chặn.
#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ContainerId, ContainerKind};

    fn header() -> Header {
        let container = ContainerId::new([1; 16]).unwrap();
        Header {
            suite: ContentSuite::Aes256Gcm,
            chunk: ChunkSize::KiB64,
            context: FileContext {
                scope: Scope::new(ContainerKind::Space, container, 1).unwrap(),
                file: FileId::new([2; 16]).unwrap(),
                object_version: 1,
                kind: ContentKind::Original,
            },
            salt: [3; SALT_LEN],
            nonce_prefix: [0; PREFIX_FIELD],
        }
    }

    fn open(bytes: &[u8]) -> Result<EncryptedFile<&[u8]>, Error> {
        EncryptedFile::open(bytes, &FileKey::fixed([4; 32]), &header().context)
    }

    fn write(header: &Header, inner: &[u8]) -> Vec<u8> {
        let (stream, raw) = header.derive(&FileKey::fixed([4; 32])).unwrap();
        let mut chunk = inner.to_vec();
        stream.seal(0, true, &mut chunk).unwrap();
        [raw.as_slice(), &chunk].concat()
    }

    #[test]
    fn commitment_is_checked_even_when_every_tag_is_valid() {
        let header = header();
        let (_, mut raw) = header.derive(&FileKey::fixed([4; 32])).unwrap();
        raw[HEADER_LEN - 1] ^= 1;
        let mut okm = [0; 64];
        Hkdf::<Sha256>::new(Some(&header.salt), &[4; 32])
            .expand_multi_info(&[KEY_LABEL, header.encode_fields().as_slice()], &mut okm)
            .unwrap();
        let stream = Stream::new(header.suite, &okm[..32], &[0; 7], &raw).unwrap();
        let mut chunk = vec![0; 8];
        stream.seal(0, true, &mut chunk).unwrap();
        let bytes = [raw.as_slice(), &chunk].concat();
        assert_eq!(open(&bytes).err(), Some(Error::Authentication));
    }

    #[test]
    fn unused_nonce_bytes_must_be_zero() {
        let mut header = header();
        header.nonce_prefix[18] = 1;
        assert_eq!(open(&write(&header, &[0; 8])).err(), Some(Error::Malformed));
    }

    #[test]
    fn length_and_padding_must_be_canonical() {
        let inner = |len: u64, rest: &[u8]| [&len.to_be_bytes(), rest].concat();
        let header = header();
        open(&write(&header, &inner(1, &[7, 0])))
            .unwrap()
            .verify_all()
            .unwrap();
        for (len, rest) in [
            (1, &[7][..]),
            (1, &[7, 0, 0]),
            (9, &[7, 0]),
            (u64::MAX, &[7, 0]),
        ] {
            assert!(open(&write(&header, &inner(len, rest))).is_err(), "{len}");
        }
        let hidden = write(&header, &inner(1, &[7, 1]));
        assert_eq!(open(&hidden).unwrap().verify_all(), Err(Error::Malformed));
    }
}

#[cfg(test)]
#[path = "h5_file_reader.rs"]
mod h5_file_reader;
