//! Mã hóa trường cố định, big-endian. Không có trường tùy chọn: mỗi giá trị có
//! đúng một cách biểu diễn, trình đọc từ chối phần còn dư.

use crate::{Error, PROTOTYPE_VERSION};

#[derive(Default)]
pub(crate) struct Writer(Vec<u8>);

impl Writer {
    /// Mở đầu chung: 4 byte nhận dạng, phiên bản, mã thuật toán.
    pub(crate) fn begin(magic: [u8; 4], suite: u16) -> Self {
        let mut out = Self::default();
        out.bytes(&magic).u16(PROTOTYPE_VERSION).u16(suite);
        out
    }

    pub(crate) fn bytes(&mut self, bytes: &[u8]) -> &mut Self {
        self.0.extend_from_slice(bytes);
        self
    }

    pub(crate) fn u8(&mut self, value: u8) -> &mut Self {
        self.bytes(&[value])
    }

    pub(crate) fn u16(&mut self, value: u16) -> &mut Self {
        self.bytes(&value.to_be_bytes())
    }

    pub(crate) fn u32(&mut self, value: u32) -> &mut Self {
        self.bytes(&value.to_be_bytes())
    }

    pub(crate) fn u64(&mut self, value: u64) -> &mut Self {
        self.bytes(&value.to_be_bytes())
    }

    pub(crate) fn as_slice(&self) -> &[u8] {
        &self.0
    }

    pub(crate) fn finish(self) -> Vec<u8> {
        self.0
    }
}

pub(crate) struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    pub(crate) const fn new(bytes: &'a [u8]) -> Self {
        Self(bytes)
    }

    /// Đọc phần mở đầu và trả mã thuật toán; nơi gọi đối chiếu danh sách đóng.
    pub(crate) fn begin(&mut self, magic: [u8; 4]) -> Result<u16, Error> {
        if self.array::<4>()? != magic {
            return Err(Error::Malformed);
        }
        if self.u16()? != PROTOTYPE_VERSION {
            return Err(Error::UnsupportedVersion);
        }
        self.u16()
    }

    pub(crate) fn take(&mut self, len: usize) -> Result<&'a [u8], Error> {
        let (head, tail) = self.0.split_at_checked(len).ok_or(Error::Malformed)?;
        self.0 = tail;
        Ok(head)
    }

    pub(crate) fn array<const N: usize>(&mut self) -> Result<[u8; N], Error> {
        self.take(N)?.try_into().map_err(|_| Error::Malformed)
    }

    pub(crate) fn u8(&mut self) -> Result<u8, Error> {
        self.array::<1>().map(|b| b[0])
    }

    pub(crate) fn u16(&mut self) -> Result<u16, Error> {
        self.array().map(u16::from_be_bytes)
    }

    pub(crate) fn u32(&mut self) -> Result<u32, Error> {
        self.array().map(u32::from_be_bytes)
    }

    pub(crate) fn u64(&mut self) -> Result<u64, Error> {
        self.array().map(u64::from_be_bytes)
    }

    pub(crate) const fn rest(self) -> &'a [u8] {
        self.0
    }

    pub(crate) const fn end(&self) -> Result<(), Error> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(Error::Malformed)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parser_cases;

    #[test]
    fn seeded_codec_checks_magic_versions_truncation_and_untrusted_lengths() {
        let magic = *b"TEST";
        let mut writer = Writer::begin(magic, 1);
        writer.u32(3).bytes(b"abc");
        let seed = writer.finish();
        let decode = |bytes: &[u8]| -> Result<(u16, Vec<u8>), Error> {
            let mut reader = Reader::new(bytes);
            let suite = reader.begin(magic)?;
            let len = reader.u32()? as usize;
            let body = reader.take(len)?.to_vec();
            reader.end()?;
            Ok((suite, body))
        };
        assert_eq!(decode(&seed), Ok((1, b"abc".to_vec())));
        for len in 0..seed.len() {
            assert!(decode(&seed[..len]).is_err());
        }
        let mut declared_max = seed.clone();
        declared_max[8..12].copy_from_slice(&u32::MAX.to_be_bytes());
        assert_eq!(decode(&declared_max), Err(Error::Malformed));
        let mut direct = Reader::new(b"abc");
        assert_eq!(direct.take(usize::MAX), Err(Error::Malformed));
        assert_eq!(direct.take(3), Ok(&b"abc"[..]));
        parser_cases::exercise(&seed, |bytes| {
            if let Ok((suite, body)) = decode(bytes) {
                let mut writer = Writer::begin(magic, suite);
                writer
                    .u32(u32::try_from(body.len()).expect("bounded body"))
                    .bytes(&body);
                assert_eq!(writer.finish(), bytes);
            }
        });
    }
}
